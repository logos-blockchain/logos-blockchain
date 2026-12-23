use core::fmt::{Display, Formatter};
use std::{error::Error, fmt, ops::Mul as _};

use ark_bn254::{Bn254, Fq12, Fr, G1Affine, G1Projective};
use ark_ec::{
    VariableBaseMSM as _,
    pairing::{MillerLoopOutput, Pairing},
};
use ark_ff::{One as _, PrimeField, Zero as _};
use ark_groth16::{Groth16, r1cs_to_qap::LibsnarkReduction};
use ark_relations::r1cs::SynthesisError;
use ark_std::rand::{Rng as _, thread_rng};
use rayon::{
    iter::{IndexedParallelIterator as _, ParallelIterator as _},
    slice::ParallelSlice as _,
};

use crate::{proof::Proof, verification_key::PreparedVerificationKey};

/// Error returned when Groth16 verification cannot be carried out.
///
/// Wraps `ark_relations`' `SynthesisError`. That type only implements
/// [`std::error::Error`] when `ark-relations/std` is on, and we deliberately
/// keep it off: it is an optional dependency that drags in `tracing-subscriber`
/// 0.2 (RUSTSEC-2025-0055). Wrapping it here lets callers keep treating the
/// failure as a `std` error without pulling that in.
#[derive(Debug)]
pub struct VerificationError(SynthesisError);

impl Display for VerificationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Error for VerificationError {}

pub fn groth16_verify<E: Pairing>(
    vk: &PreparedVerificationKey<E>,
    proof: &Proof<E>,
    public_inputs: &[E::ScalarField],
) -> Result<bool, VerificationError> {
    let proof: ark_groth16::Proof<E> = proof.into();
    Groth16::<E, LibsnarkReduction>::verify_proof(vk.as_ref(), &proof, public_inputs)
        .map_err(VerificationError)
}

// The random coefficients of a batch. 128 bits bound the probability that an
// invalid proof passes to 2^-128, and halve the scalar multiplications of each
// proof against coefficients of the full field.
fn batch_coefficients<F: PrimeField>(count: usize) -> Vec<F> {
    let mut rng = thread_rng();
    std::iter::repeat_with(|| F::from(rng.r#gen::<u128>()))
        .take(count)
        .collect()
}

/// The proofs that go through one Miller loop, on one thread.
///
/// The Miller loop of arkworks squares its accumulator once per step for
/// each group of 4 pairs it is given, and runs the groups one after the
/// other. A chunk of 4 proofs thus does the same work as one loop over all
/// of them, while a smaller chunk repeats the squarings and a larger one
/// gives the pool fewer tasks to balance.
const PROOFS_PER_MILLER_LOOP: usize = 4;

/// Verifies BN254 proofs, each with its public inputs, as one batch, on the
/// threads of the global `rayon` pool.
///
/// The work that grows with the number of proofs is split over the threads:
/// a scalar multiplication and a Miller loop for each proof. Their products
/// are combined into the single final exponentiation of the batch.
#[must_use]
pub fn groth16_batch_verify(
    vk: &PreparedVerificationKey<Bn254>,
    proofs_and_inputs: &[(Proof<Bn254>, Vec<Fr>)],
) -> bool {
    // A verification key holds a point for the constant term and one for each
    // public input, so each proof needs exactly one input fewer than the key
    // has points.
    let Some(inputs_per_proof) = vk.gamma_abc_g1().len().checked_sub(1) else {
        return false;
    };
    if proofs_and_inputs
        .iter()
        .any(|(_, inputs)| inputs.len() != inputs_per_proof)
    {
        return false;
    }

    let ri: Vec<Fr> = batch_coefficients(proofs_and_inputs.len());
    let r_sum: Fr = ri.iter().sum();

    let pis_c: Vec<G1Affine> = proofs_and_inputs
        .iter()
        .map(|(proof, _)| proof.pi_c)
        .collect();

    let batched_public_inputs: Vec<Fr> = std::iter::once(r_sum)
        .chain((0..inputs_per_proof).map(|i| {
            ri.iter()
                .zip(proofs_and_inputs.iter())
                .map(|(r, (_, inputs))| *r * inputs[i])
                .sum()
        }))
        .collect();

    let (proofs_loop, vk_loop) = rayon::join(
        || {
            proofs_and_inputs
                .par_chunks(PROOFS_PER_MILLER_LOOP)
                .zip(ri.par_chunks(PROOFS_PER_MILLER_LOOP))
                .map(|(chunk, ri)| {
                    let (g1_terms, g2_terms): (
                        Vec<<Bn254 as Pairing>::G1Prepared>,
                        Vec<<Bn254 as Pairing>::G2Prepared>,
                    ) = chunk
                        .iter()
                        .zip(ri)
                        .map(|((proof, _), r)| {
                            (
                                <Bn254 as Pairing>::G1Prepared::from(proof.pi_a.mul(*r)),
                                proof.pi_b.into(),
                            )
                        })
                        .unzip();
                    Bn254::multi_miller_loop(g1_terms, g2_terms).0
                })
                .reduce(Fq12::one, |a, b| a * b)
        },
        || {
            let batched_pi_c =
                G1Projective::msm(&pis_c, &ri).expect("msm fails only when slice length differ");
            let batched_ic = G1Projective::msm(vk.gamma_abc_g1(), &batched_public_inputs)
                .expect("msm fails only when slice length differ");
            let g1_terms: [<Bn254 as Pairing>::G1Prepared; 3] = [
                <Bn254 as Pairing>::G1Prepared::from(-vk.alpha_g1().mul(r_sum)),
                <Bn254 as Pairing>::G1Prepared::from(batched_ic),
                <Bn254 as Pairing>::G1Prepared::from(batched_pi_c),
            ];
            let g2_terms: [<Bn254 as Pairing>::G2Prepared; 3] = [
                vk.beta_g2().into(),
                vk.gamma_g2_neg_pc().clone(),
                vk.delta_g2_neg_pc().clone(),
            ];
            Bn254::multi_miller_loop(g1_terms, g2_terms).0
        },
    );

    Bn254::final_exponentiation(MillerLoopOutput(proofs_loop * vk_loop))
        .is_some_and(|check| check.is_zero())
}

#[cfg(test)]
mod tests {
    use std::{ops::Deref as _, sync::LazyLock};

    use serde_json::{Value, json};

    use super::*;
    use crate::{
        Groth16Input, Groth16InputDeser, Groth16Proof, Groth16ProofJsonDeser,
        Groth16VerificationKey, Groth16VerificationKeyJsonDeser,
    };

    static VK: LazyLock<Value> = LazyLock::new(|| {
        json!({
          "protocol": "groth16",
          "curve": "bn128",
          "nPublic": 8,
          "vk_alpha_1": [
            "20491192805390485299153009773594534940189261866228447918068658471970481763042",
            "9383485363053290200918347156157836566562967994039712273449902621266178545958",
            "1"
          ],
          "vk_beta_2": [
            [
              "6375614351688725206403948262868962793625744043794305715222011528459656738731",
              "4252822878758300859123897981450591353533073413197771768651442665752259397132"
            ],
            [
              "10505242626370262277552901082094356697409835680220590971873171140371331206856",
              "21847035105528745403288232691147584728191162732299865338377159692350059136679"
            ],
            [
              "1",
              "0"
            ]
          ],
          "vk_gamma_2": [
            [
              "10857046999023057135944570762232829481370756359578518086990519993285655852781",
              "11559732032986387107991004021392285783925812861821192530917403151452391805634"
            ],
            [
              "8495653923123431417604973247489272438418190587263600148770280649306958101930",
              "4082367875863433681332203403145435568316851327593401208105741076214120093531"
            ],
            [
              "1",
              "0"
            ]
          ],
          "vk_delta_2": [
            [
              "10857046999023057135944570762232829481370756359578518086990519993285655852781",
              "11559732032986387107991004021392285783925812861821192530917403151452391805634"
            ],
            [
              "8495653923123431417604973247489272438418190587263600148770280649306958101930",
              "4082367875863433681332203403145435568316851327593401208105741076214120093531"
            ],
            [
              "1",
              "0"
            ]
          ],
          "vk_alphabeta_12": [
            [
              [
                "2029413683389138792403550203267699914886160938906632433982220835551125967885",
                "21072700047562757817161031222997517981543347628379360635925549008442030252106"
              ],
              [
                "5940354580057074848093997050200682056184807770593307860589430076672439820312",
                "12156638873931618554171829126792193045421052652279363021382169897324752428276"
              ],
              [
                "7898200236362823042373859371574133993780991612861777490112507062703164551277",
                "7074218545237549455313236346927434013100842096812539264420499035217050630853"
              ]
            ],
            [
              [
                "7077479683546002997211712695946002074877511277312570035766170199895071832130",
                "10093483419865920389913245021038182291233451549023025229112148274109565435465"
              ],
              [
                "4595479056700221319381530156280926371456704509942304414423590385166031118820",
                "19831328484489333784475432780421641293929726139240675179672856274388269393268"
              ],
              [
                "11934129596455521040620786944827826205713621633706285934057045369193958244500",
                "8037395052364110730298837004334506829870972346962140206007064471173334027475"
              ]
            ]
          ],
          "IC": [
            [
              "12435027896306279335193308081547588397707908354296203708986426498811137282805",
              "1442224100712712328150106930749826054966358757418009409064262428311438297589",
              "1"
            ],
            [
              "6735289222268620887967101274979053291171490931365310833145702788124436306172",
              "9508959186325531371812230880333707564381251143253667590318797673905874656876",
              "1"
            ],
            [
              "18473388283757542137959421863159345574612491564845354899214639118208041462528",
              "18694560805112314918061014137720005546519432757072656793585858269938858875786",
              "1"
            ],
            [
              "14967980733094356746724483499152644406535805007874369203174937895115670061148",
              "21728985130787642996653019574511069426374543279373944744758299867225875316207",
              "1"
            ],
            [
              "2382193504388354063042061240913607011189297257126245603646126957113028251067",
              "3186788563303315565192587592243750128841672669733123922563414054674374354455",
              "1"
            ],
            [
              "18815251261767293524033866532395010820316526629864592538806627807808874450256",
              "14404431525267621164746248685134916870545882017438687959827868761075391115140",
              "1"
            ],
            [
              "2878782699870421548853699842350275130789491211417932280378631526118618555825",
              "13892724600248241307159136198318007050224821820754006064007333455611109868450",
              "1"
            ],
            [
              "579707933191239712100492334635245879466181955226065917287512793704772026173",
              "1238995256577015863996826154249942452365261008855283188563957554395031762036",
              "1"
            ],
            [
              "14018877585297879644865038142378378343065417965038921806374979044606559378166",
              "19185248721619886855032100865444975713606706368794309022191613560536985285760",
              "1"
            ]
          ]
        })
    });

    static PROOF: LazyLock<Value> = LazyLock::new(|| {
        json!({
          "pi_a": [
            "8296175608850998036255335084231000907125502603097068078993517773809496732066",
            "8263160927867860156491312948728748265016489542834411322655068343855704802368",
            "1"
          ],
          "pi_b": [
            [
              "21630590412244703770464699084160733144935501859194730009968664948222752546282",
              "2360176260887090528387414040841390178721803616623769558861196687249493928600"
            ],
            [
              "19520030071777612089051083418787870247443252641482678846010900794231980067541",
              "10365922284519340998921178202220836853052351283418810378278857066381010824566"
            ],
            [
              "1",
              "0"
            ]
          ],
          "pi_c": [
            "6696664968468451496397455124742234961189848064077552976860754045639269197981",
            "6523385944235793127051945618289282151393577593495757596060209123245519772531",
            "1"
          ],
          "protocol": "groth16",
          "curve": "bn128"
        })
    });

    static PI: LazyLock<Value> = LazyLock::new(|| {
        json!([
            "20355411533518962316551583414021767695266024416654937381718858980374314628607",
            "10",
            "125",
            "224544017050291497731587917515395456590972751373195855321023608221038158",
            "21888242870687514985294027879163787319377618759420784645983712289047175144239",
            "2560908565912827287507552665784789358607566611809861439260962961981744707910",
            "16032654658264631097783850361980666012858215179400660002665145514335493567351",
            "516548"
        ])
    });
    fn fixtures() -> (PreparedVerificationKey<Bn254>, Groth16Proof, Vec<Fr>) {
        let proof: Groth16Proof =
            serde_json::from_value::<Groth16ProofJsonDeser>(PROOF.deref().clone())
                .unwrap()
                .try_into()
                .unwrap();
        let vk: Groth16VerificationKey =
            serde_json::from_value::<Groth16VerificationKeyJsonDeser>(VK.deref().clone())
                .unwrap()
                .try_into()
                .unwrap();
        let pi: Vec<_> = serde_json::from_value::<Vec<Groth16InputDeser>>(PI.deref().clone())
            .unwrap()
            .into_iter()
            .map(TryInto::<Groth16Input>::try_into)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .map(Groth16Input::into_inner)
            .collect();
        (vk.into_prepared(), proof, pi)
    }

    #[test]
    fn test_verify() {
        let (pvk, proof, pi) = fixtures();
        assert!(groth16_verify(&pvk, &proof, &pi).is_ok());
    }

    #[test]
    fn batch_coefficients_are_128_bit() {
        use ark_ff::BigInteger as _;

        let coefficients = batch_coefficients::<Fr>(64);
        assert_eq!(coefficients.len(), 64);
        for coefficient in coefficients {
            assert!(coefficient.into_bigint().num_bits() <= 128);
        }
    }

    #[test]
    fn test_batch_verify_one_proof() {
        let (pvk, proof, pi) = fixtures();
        assert!(groth16_batch_verify(&pvk, &[(proof, pi)]));
    }

    #[test]
    fn test_batch_verify_over_several_miller_loops() {
        let (pvk, proof, pi) = fixtures();
        let count = 2 * PROOFS_PER_MILLER_LOOP + 1;
        let mut proofs_and_inputs = vec![(proof, pi); count];
        assert!(groth16_batch_verify(&pvk, &proofs_and_inputs));

        // A wrong public input in the last, partial chunk fails the batch.
        proofs_and_inputs[count - 1].1[0] += Fr::one();
        assert!(!groth16_batch_verify(&pvk, &proofs_and_inputs));
    }

    #[test]
    fn test_batch_verify_refuses_inputs_the_key_does_not_fit() {
        let (pvk, proof, pi) = fixtures();

        let mut longer = pi.clone();
        longer.push(Fr::one());
        assert!(!groth16_batch_verify(
            &pvk,
            &[(proof, pi.clone()), (proof, longer)]
        ));
        assert!(!groth16_batch_verify(
            &pvk,
            &[(proof, pi.clone()), (proof, pi[1..].to_vec())]
        ));
    }
}
