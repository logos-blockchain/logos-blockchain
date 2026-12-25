//! Checks the deployment that each scenario of the feature files starts,
//! without starting a node. A scenario changes its deployment through four
//! steps: a parameter set, an era schedule, a security parameter, and a
//! deployment config override. The check applies them in the order the
//! scenario's nodes do.

use std::{fs, panic, path::Path};

use cucumber::gherkin::{Feature, GherkinEnv, Scenario, Step};
use lb_node::config::RunConfig;
use lb_testing_framework::{
    TopologyConfig,
    configs::deployment::{CucumberParameterSet, EraBoundarySchedule},
};

use crate::{
    common::deployment_check::{first_node_run_config, print_uncle_window},
    cucumber::{
        steps::nodes::config_override::{
            apply_deployment_config_overrides, set_deployment_config_override,
        },
        world::CucumberWorld,
    },
};

/// Records in `world` the deployment change of `step`, if it makes one.
fn configure(world: &mut CucumberWorld, step: &str) {
    if let Some(rest) = step.strip_prefix("I have deployment config override \"") {
        let (path, value) = rest
            .strip_suffix('"')
            .and_then(|rest| rest.split_once("\" as \""))
            .unwrap_or_else(|| panic!("Malformed step: {step}"));
        set_deployment_config_override(world, step, path, value)
            .unwrap_or_else(|error| panic!("{step}: {error}"));
    } else if let Some(k) = step.strip_prefix("the cluster uses cryptarchia security parameter ") {
        world.set_cryptarchia_security_param(
            k.parse().unwrap_or_else(|error| panic!("{step}: {error}")),
        );
    } else if let Some(name) = step.strip_prefix("the cluster uses parameter set \"") {
        let name = name
            .strip_suffix('"')
            .unwrap_or_else(|| panic!("Malformed step: {step}"));
        world.cluster.cucumber_parameter_set = Some(
            CucumberParameterSet::from_name(name)
                .unwrap_or_else(|| panic!("Unknown parameter set: {step}")),
        );
    } else if let Some(rest) = step.strip_prefix("the cluster uses era schedule from era ") {
        let numbers: Vec<u32> = rest
            .split(' ')
            .filter_map(|word| word.parse().ok())
            .collect();
        let [previous_era, target_era, first_epoch] = numbers[..] else {
            panic!("Malformed step: {step}");
        };
        world.startup.era_boundary_schedule = Some(
            EraBoundarySchedule::new(previous_era, target_era, first_epoch)
                .unwrap_or_else(|error| panic!("{step}: {error}")),
        );
    }
}

/// The configuration of a node of the scenario whose steps `world` recorded.
fn run_config(world: &CucumberWorld) -> RunConfig {
    let mut topology = TopologyConfig::with_node_numbers(1);
    if let Some(parameter_set) = world.cluster.cucumber_parameter_set {
        topology = topology.with_parameter_set(parameter_set);
    }
    if let Some(schedule) = world.startup.era_boundary_schedule {
        topology = topology.with_era_boundary_schedule(schedule);
    }
    let mut config = first_node_run_config(topology);
    world
        .startup
        .manual_node_config_overrides
        .apply_to(&mut config);
    apply_deployment_config_overrides(&mut config, &world.startup.deployment_config_overrides)
        .unwrap_or_else(|error| panic!("The deployment config overrides must apply: {error}"));
    config
}

/// Each run of `scenario`: its steps, after the `background` steps, with the
/// placeholders of a Scenario Outline replaced by one row of its examples.
fn runs(background: &[Step], scenario: &Scenario) -> Vec<(String, Vec<String>)> {
    let steps = || background.iter().chain(&scenario.steps);
    let rows: Vec<(String, Vec<(String, String)>)> = scenario
        .examples
        .iter()
        .filter_map(|examples| examples.table.as_ref())
        .flat_map(|table| {
            let (header, rows) = table.rows.split_first().expect("A table has a header.");
            rows.iter().map(move |row| {
                (
                    row.join(", "),
                    header.iter().cloned().zip(row.iter().cloned()).collect(),
                )
            })
        })
        .collect();
    if rows.is_empty() {
        return vec![(
            scenario.name.clone(),
            steps().map(|step| step.value.clone()).collect(),
        )];
    }
    rows.into_iter()
        .map(|(label, values)| {
            let fill = |text: &str| {
                values.iter().fold(text.to_owned(), |text, (name, cell)| {
                    text.replace(&format!("<{name}>"), cell)
                })
            };
            let steps = steps().map(|step| fill(&step.value)).collect();
            (format!("{} [{label}]", fill(&scenario.name)), steps)
        })
        .collect()
}

#[test]
fn every_scenario_deployment_is_valid() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("cucumber_tests/features");
    let mut paths: Vec<_> = fs::read_dir(&directory)
        .expect("The features directory must be readable.")
        .map(|entry| entry.expect("The entry must be readable.").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "feature")
        })
        .collect();
    paths.sort();
    assert_ne!(paths.len(), 0, "No feature file found.");
    let mut invalid = Vec::new();
    for path in paths {
        let feature = Feature::parse_path(&path, GherkinEnv::default())
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let feature_background = feature
            .background
            .as_ref()
            .map_or(&[][..], |background| &background.steps);
        let scenarios = feature
            .scenarios
            .iter()
            .map(|scenario| (feature_background.to_vec(), scenario))
            .chain(feature.rules.iter().flat_map(|rule| {
                let background = feature_background
                    .iter()
                    .chain(
                        rule.background
                            .iter()
                            .flat_map(|background| &background.steps),
                    )
                    .cloned()
                    .collect::<Vec<_>>();
                rule.scenarios
                    .iter()
                    .map(move |scenario| (background.clone(), scenario))
            }));
        for (background, scenario) in scenarios {
            for (name, steps) in runs(&background, scenario) {
                let name = format!("{file}: {name}");
                let checked = panic::catch_unwind(|| {
                    let mut world = CucumberWorld::default();
                    for step in &steps {
                        configure(&mut world, step);
                    }
                    print_uncle_window(&name, &run_config(&world));
                });
                if checked.is_err() {
                    invalid.push(name);
                }
            }
        }
    }
    assert!(invalid.is_empty(), "Invalid deployments: {invalid:#?}");
}
