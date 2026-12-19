use std::{fmt, io};

#[derive(Debug)]
pub struct AdapterError {
    message: String,
}

impl AdapterError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub(crate) fn context(label: &str, error: impl fmt::Display) -> Self {
        Self::new(format!("{label}: {error}"))
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AdapterError {}

impl From<io::Error> for AdapterError {
    fn from(error: io::Error) -> Self {
        Self::context("I/O failure", error)
    }
}

pub(crate) type Result<T> = std::result::Result<T, AdapterError>;
