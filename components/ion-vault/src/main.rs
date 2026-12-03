#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ion_vault::{
    Credential, KdfParams, MAX_CIPHERTEXT_BYTES, MAX_CREDENTIAL_BYTES, change_credential_file,
    create_or_replace, decode_plaintext, encode_plaintext, open_file, read_bounded, write_atomic,
};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    match run() {
        Ok(message) => {
            eprintln!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("ion-vault: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<&'static str, String> {
    let mut args = env::args_os();
    let _program = args.next();
    let command = args.next().ok_or_else(usage)?;
    let options = parse_options(args.collect())?;
    match command.to_string_lossy().as_ref() {
        "create" => {
            let plaintext_path = required(&options, "--plaintext")?;
            let output = required(&options, "--output")?;
            let credential = read_credential(required(&options, "--credential-file")?)?;
            let plaintext_bytes = Zeroizing::new(
                read_bounded(&plaintext_path, MAX_CIPHERTEXT_BYTES)
                    .map_err(|error| error.to_string())?,
            );
            let plaintext =
                decode_plaintext(&plaintext_bytes).map_err(|error| error.to_string())?;
            create_or_replace(&output, &plaintext, &credential, KdfParams::PROFILE_FLOOR)
                .map_err(|error| error.to_string())?;
            Ok("created encrypted Ion vault")
        }
        "open" => {
            let input = required(&options, "--input")?;
            let output = required(&options, "--output")?;
            let credential = read_credential(required(&options, "--credential-file")?)?;
            let plaintext = open_file(&input, &credential).map_err(|error| error.to_string())?;
            let plaintext_bytes =
                Zeroizing::new(encode_plaintext(&plaintext).map_err(|error| error.to_string())?);
            write_atomic(&output, &plaintext_bytes).map_err(|error| error.to_string())?;
            Ok("opened Ion vault into a mode-0600 plaintext file; protect or delete it promptly")
        }
        "change-passphrase" => {
            let input = required(&options, "--input")?;
            let output = required(&options, "--output")?;
            let old = read_credential(required(&options, "--credential-file")?)?;
            let new = read_credential(required(&options, "--new-credential-file")?)?;
            change_credential_file(&input, &output, &old, &new, KdfParams::PROFILE_FLOOR)
                .map_err(|error| error.to_string())?;
            Ok("rewrapped Ion vault with fresh salt and nonce")
        }
        _ => Err(usage()),
    }
}

fn parse_options(args: Vec<OsString>) -> Result<Vec<(String, PathBuf)>, String> {
    if args.len() % 2 != 0 {
        return Err(usage());
    }
    let mut options = Vec::new();
    for pair in args.chunks_exact(2) {
        let name = pair[0].to_str().ok_or_else(usage)?.to_owned();
        if !matches!(
            name.as_str(),
            "--plaintext" | "--input" | "--output" | "--credential-file" | "--new-credential-file"
        ) || options.iter().any(|(existing, _)| existing == &name)
        {
            return Err(usage());
        }
        options.push((name, PathBuf::from(&pair[1])));
    }
    Ok(options)
}

fn required(options: &[(String, PathBuf)], name: &str) -> Result<PathBuf, String> {
    options
        .iter()
        .find_map(|(key, value)| (key == name).then(|| value.clone()))
        .ok_or_else(usage)
}

fn read_credential(path: PathBuf) -> Result<Credential, String> {
    let bytes =
        read_bounded(Path::new(&path), MAX_CREDENTIAL_BYTES).map_err(|error| error.to_string())?;
    Credential::new(bytes).map_err(|error| error.to_string())
}

fn usage() -> String {
    "usage:\n  ion-vault create --plaintext FILE --output FILE --credential-file FILE\n  ion-vault open --input FILE --output FILE --credential-file FILE\n  ion-vault change-passphrase --input FILE --output FILE --credential-file OLD --new-credential-file NEW\ncredential files are read as exact opaque bytes; no newline is trimmed"
        .to_owned()
}
