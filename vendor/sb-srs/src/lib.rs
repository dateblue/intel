pub mod ir;
pub mod srs;
pub use ir::*;
pub mod parser {
    #[derive(Debug, thiserror::Error)]
    pub enum ParseError {
        #[error("unsupported SRS version {0}")]
        UnsupportedVersion(u64),
        #[error("unsupported SRS field {0}")]
        UnsupportedField(&'static str),
        #[error("invalid SRS rule {0}")]
        InvalidRule(String),
        #[error("bad SRS stream {0}")]
        Other(String),
    }
}
