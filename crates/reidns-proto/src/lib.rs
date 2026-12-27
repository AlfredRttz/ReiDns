pub mod arq;
pub mod codec;
pub mod config;
pub mod crypto;
pub mod fec;
pub mod frame;
pub mod wire;

use std::fmt;

pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    MalformedDns(&'static str),
    ZoneMismatch,
    InvalidEncoding(&'static str),
    InvalidFrame(&'static str),
    Crypto(&'static str),
    Replay,
    Decompress,
    Fec(&'static str),
    InvalidUri(&'static str),
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MalformedDns(s) => write!(f, "malformed DNS: {s}"),
            Error::ZoneMismatch => f.write_str("DNS query does not match configured zone"),
            Error::InvalidEncoding(s) => write!(f, "invalid encoding: {s}"),
            Error::InvalidFrame(s) => write!(f, "invalid frame: {s}"),
            Error::Crypto(s) => write!(f, "crypto error: {s}"),
            Error::Replay => f.write_str("replayed packet"),
            Error::Decompress => f.write_str("decompression failed"),
            Error::Fec(s) => write!(f, "FEC error: {s}"),
            Error::InvalidUri(s) => write!(f, "invalid URI: {s}"),
            Error::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
