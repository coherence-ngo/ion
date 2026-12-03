use std::{env, io::Write, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(bytes) => {
            if let Err(error) = std::io::stdout().lock().write_all(&bytes) {
                eprintln!("ion-role-rust-core: stdout write failed: {error}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ion-role-rust-core: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<Vec<u8>, ion_role_rust_core::AdapterError> {
    let mut arguments = env::args_os().skip(1);
    let request_path = arguments.next().map(PathBuf::from).ok_or_else(|| {
        ion_role_rust_core::AdapterError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected sealed request path and isolated run root",
        ))
    })?;
    let run_root = arguments.next().map(PathBuf::from).ok_or_else(|| {
        ion_role_rust_core::AdapterError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected sealed request path and isolated run root",
        ))
    })?;
    if arguments.next().is_some() {
        return Err(ion_role_rust_core::AdapterError::from(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "adapter accepts exactly two path arguments",
        )));
    }
    ion_role_rust_core::execute_role(&request_path, &run_root)
}
