//! Standalone Android diagnostic. No production service or private operations.
#[path = "../../src/chiribana_status.rs"]
mod status;

use chiribana_native::{ProviderError, ProviderResult};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    chiribana_native::run(&args, |capability, method, params| {
        if (capability, method) != ("status", "get") || !params.is_empty() {
            return Err(ProviderError::new("method_not_allowed", "expected status get"));
        }
        Ok(ProviderResult::data(status::snapshot()))
    })
}
