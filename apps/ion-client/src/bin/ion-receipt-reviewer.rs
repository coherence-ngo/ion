// Signs a bounded Receipt directory command with the owner's enrolled device.
#![forbid(unsafe_code)]
#[path = "../../../receipt/native/review_signer.rs"]
mod review_signer;
use ion_vault::{Credential, MAX_CREDENTIAL_BYTES, open_file, read_bounded};
use serde_json::Value;
use std::{env, error::Error, path::Path, process::ExitCode};

fn run() -> Result<Value, Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [mode, vault, unlock, rest @ ..] = args.as_slice() else {
        return Err("Use identity VAULT UNLOCK or sign VAULT UNLOCK NETWORK ACTION TARGET.".into());
    };
    let credential = Credential::new(read_bounded(Path::new(unlock), MAX_CREDENTIAL_BYTES)?)?;
    let signer = review_signer::Reviewer::open(&open_file(Path::new(vault), &credential)?)?;
    match (mode.as_str(), rest) {
        ("identity", []) => Ok(signer.enrollment()),
        ("sign", [network, action, target]) => signer.sign(network, action, target),
        _ => Err("Unknown review command.".into()),
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
