//! Program entrypoint definitions

use {
    crate::processor::Processor,
    solana_program::{
        account_info::AccountInfo, entrypoint::ProgramResult, program_error::ProgramError,
        pubkey::Pubkey,
    },
};

solana_program::entrypoint!(process_instruction);
fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if let Err(error) = Processor::process(program_id, accounts, instruction_data) {
        if let ProgramError::Custom(code) = error {
            if let Some(swap_error) =
                <crate::error::SwapError as num_traits::FromPrimitive>::from_u32(code)
            {
                swap_error.log();
            }
        }
        return Err(error);
    }
    Ok(())
}
