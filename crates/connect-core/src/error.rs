use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConnectError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("Certificate error: {0}")]
    Cert(String),

    #[error("Protocol serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Peer not found: {0}")]
    PeerNotFound(String),

    #[error("Pairing rejected by remote peer")]
    PairingRejected,

    #[error("Pairing code mismatch")]
    PairingCodeMismatch,

    #[error("Untrusted peer certificate: {0}")]
    UntrustedPeer(String),

    #[error("Transfer error: {0}")]
    Transfer(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("General error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, ConnectError>;
