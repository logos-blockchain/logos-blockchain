use lbc_types::native::Witness;

use crate::PoQWitnessInputs;

pub fn generate_witness(inputs: PoQWitnessInputs) -> Result<Witness, lb_proofs_error::Error> {
    let witness_input: lbc_poq_sys::PoqWitnessInput<'_> = inputs.try_into()?;
    lbc_poq_sys::generate_witness(&witness_input).map_err(Into::into)
}
