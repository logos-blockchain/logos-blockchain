use lbc_types::native::Witness;

use crate::PoCWitnessInputs;

pub fn generate_witness(inputs: PoCWitnessInputs) -> Result<Witness, lb_proofs_error::Error> {
    let witness_input: lbc_poc_sys::PocWitnessInput<'_> = inputs.try_into()?;
    lbc_poc_sys::generate_witness(&witness_input).map_err(Into::into)
}
