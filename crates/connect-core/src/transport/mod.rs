use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use byteorder::{BigEndian, ByteOrder};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
pub use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::crypto::{compute_fingerprint, Identity, KnownPeers};
use crate::error::{ConnectError, Result};
use crate::protocol::Message;

pub const HEARTBEAT_INTERVAL_SECS: u64 = 8;
pub const HEARTBEAT_TIMEOUT_SECS: u64 = 16;
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MB

pub type TlsServerStream = tokio_rustls::server::TlsStream<TcpStream>;
pub type TlsClientStream = tokio_rustls::client::TlsStream<TcpStream>;

pub struct FramedStream<S> {
    stream: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedStream<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    pub async fn send_msg(&mut self, msg: &Message) -> Result<()> {
        let bytes = msg.to_bytes()?;
        let len = bytes.len() as u32;
        let mut header = [0u8; 4];
        BigEndian::write_u32(&mut header, len);

        self.stream.write_all(&header).await?;
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv_msg(&mut self) -> Result<Message> {
        let mut header = [0u8; 4];
        self.stream.read_exact(&mut header).await?;
        let len = BigEndian::read_u32(&header) as usize;

        if len > MAX_FRAME_SIZE {
            return Err(ConnectError::Protocol(format!(
                "Frame size {} exceeds maximum {}",
                len, MAX_FRAME_SIZE
            )));
        }

        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;
        let msg = Message::from_bytes(&buf)?;
        Ok(msg)
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Thread-safe set of trusted peer certificate fingerprints for mTLS pinning.
#[derive(Debug, Clone, Default)]
pub struct TrustedFingerprints {
    fingerprints: Arc<RwLock<HashSet<String>>>,
}

impl TrustedFingerprints {
    pub fn new<I: IntoIterator<Item = String>>(fps: I) -> Self {
        Self {
            fingerprints: Arc::new(RwLock::new(fps.into_iter().collect())),
        }
    }

    pub fn from_known_peers(known: &KnownPeers) -> Self {
        Self::new(known.peers.keys().cloned())
    }

    pub fn insert(&self, fingerprint: String) {
        if let Ok(mut guard) = self.fingerprints.write() {
            guard.insert(fingerprint);
        }
    }

    pub fn remove(&self, fingerprint: &str) {
        if let Ok(mut guard) = self.fingerprints.write() {
            guard.remove(fingerprint);
        }
    }

    pub fn replace_from_known_peers(&self, known: &KnownPeers) {
        if let Ok(mut guard) = self.fingerprints.write() {
            *guard = known.peers.keys().cloned().collect();
        }
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints
            .read()
            .map(|guard| guard.contains(fingerprint))
            .unwrap_or(false)
    }
}

#[derive(Debug)]
struct PinnedPeerVerifier {
    trusted: TrustedFingerprints,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PinnedPeerVerifier {
    fn new(trusted: TrustedFingerprints) -> Self {
        Self {
            trusted,
            supported_algs: rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        }
    }

    fn verify_pinned(
        &self,
        end_entity: &CertificateDer<'_>,
    ) -> std::result::Result<(), RustlsError> {
        let fp = compute_fingerprint(end_entity.as_ref());
        if self.trusted.contains(&fp) {
            Ok(())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }
}

impl ServerCertVerifier for PinnedPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        self.verify_pinned(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

impl ClientCertVerifier for PinnedPeerVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, RustlsError> {
        self.verify_pinned(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn identity_cert_and_key(
    identity: &Identity,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes())
        .map_err(|e| ConnectError::Cert(format!("Failed to parse private key PEM: {}", e)))?;
    Ok((vec![cert], key))
}

/// Helpers for mutual-TLS (mTLS) connections authenticated by pinned peer fingerprints.
pub struct TlsTransport;

impl TlsTransport {
    pub fn acceptor(identity: &Identity, known_peers: &KnownPeers) -> Result<TlsAcceptor> {
        Self::acceptor_with_store(identity, TrustedFingerprints::from_known_peers(known_peers))
    }

    pub fn acceptor_with_store(
        identity: &Identity,
        trusted: TrustedFingerprints,
    ) -> Result<TlsAcceptor> {
        let (certs, key) = identity_cert_and_key(identity)?;
        let verifier = Arc::new(PinnedPeerVerifier::new(trusted));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ConnectError::Tls(format!("TLS server protocol config failed: {}", e)))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| ConnectError::Tls(format!("TLS server cert config failed: {}", e)))?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    pub fn connector(identity: &Identity, known_peers: &KnownPeers) -> Result<TlsConnector> {
        Self::connector_with_store(identity, TrustedFingerprints::from_known_peers(known_peers))
    }

    pub fn connector_for_fingerprint(
        identity: &Identity,
        fingerprint: &str,
    ) -> Result<TlsConnector> {
        Self::connector_with_store(
            identity,
            TrustedFingerprints::new(std::iter::once(fingerprint.to_string())),
        )
    }

    pub fn connector_with_store(
        identity: &Identity,
        trusted: TrustedFingerprints,
    ) -> Result<TlsConnector> {
        let (certs, key) = identity_cert_and_key(identity)?;
        let verifier = Arc::new(PinnedPeerVerifier::new(trusted));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ConnectError::Tls(format!("TLS client protocol config failed: {}", e)))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(certs, key)
            .map_err(|e| ConnectError::Tls(format!("TLS client cert config failed: {}", e)))?;
        Ok(TlsConnector::from(Arc::new(config)))
    }

    pub async fn accept(
        acceptor: &TlsAcceptor,
        stream: TcpStream,
    ) -> Result<FramedStream<TlsServerStream>> {
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|e| ConnectError::Tls(format!("mTLS accept failed: {}", e)))?;
        Ok(FramedStream::new(tls_stream))
    }

    pub async fn connect(
        connector: &TlsConnector,
        stream: TcpStream,
        server_name: &str,
    ) -> Result<FramedStream<TlsClientStream>> {
        let sni = ServerName::try_from(server_name.to_string())
            .or_else(|_| ServerName::try_from("localhost".to_string()))
            .map_err(|e| ConnectError::Tls(format!("Invalid server name: {}", e)))?;
        let tls_stream = connector
            .connect(sni, stream)
            .await
            .map_err(|e| ConnectError::Tls(format!("mTLS connect failed: {}", e)))?;
        Ok(FramedStream::new(tls_stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PeerEntry;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    fn make_peer_entry(id: &str, identity: &Identity) -> PeerEntry {
        PeerEntry {
            id: id.to_string(),
            name: id.to_string(),
            fingerprint: identity.fingerprint.clone(),
            cert_der_b64: String::new(),
            added_at: 0,
            last_seen_ip: None,
            tailscale_ip: None,
            tailscale_hostname: None,
        }
    }

    #[tokio::test]
    async fn test_mtls_loopback_handshake_and_untrusted_rejection() {
        let base = std::env::temp_dir().join(format!("connect-test-mtls-{}", Uuid::new_v4()));
        let server_id = Identity::load_or_generate_in(&base.join("server"), "server").unwrap();
        let trusted_id = Identity::load_or_generate_in(&base.join("trusted"), "trusted").unwrap();
        let untrusted_id =
            Identity::load_or_generate_in(&base.join("untrusted"), "untrusted").unwrap();

        let mut server_known = KnownPeers::default();
        server_known.peers.insert(
            trusted_id.fingerprint.clone(),
            make_peer_entry("trusted", &trusted_id),
        );

        let mut client_known = KnownPeers::default();
        client_known.peers.insert(
            server_id.fingerprint.clone(),
            make_peer_entry("server", &server_id),
        );

        let acceptor = TlsTransport::acceptor(&server_id, &server_known).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 1. Trusted client succeeds and exchanges framed Ping/Pong
            let (sock1, _) = listener.accept().await.unwrap();
            let mut framed = TlsTransport::accept(&acceptor, sock1).await.unwrap();
            match framed.recv_msg().await.unwrap() {
                Message::Ping { timestamp } => {
                    framed.send_msg(&Message::Pong { timestamp }).await.unwrap();
                }
                other => panic!("unexpected message: {:?}", other),
            }

            // 2. Untrusted client is rejected by server's ClientCertVerifier
            let (sock2, _) = listener.accept().await.unwrap();
            let err = TlsTransport::accept(&acceptor, sock2).await;
            assert!(err.is_err(), "server must reject untrusted client cert");

            // 3. Client that doesn't trust server aborts handshake
            let (sock3, _) = listener.accept().await.unwrap();
            let _ = TlsTransport::accept(&acceptor, sock3).await;
        });

        // 1. Trusted client connects and exchanges Ping/Pong
        let trusted_connector = TlsTransport::connector(&trusted_id, &client_known).unwrap();
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let mut client_framed = TlsTransport::connect(&trusted_connector, tcp1, "localhost")
            .await
            .unwrap();
        client_framed
            .send_msg(&Message::Ping { timestamp: 42 })
            .await
            .unwrap();
        match client_framed.recv_msg().await.unwrap() {
            Message::Pong { timestamp } => assert_eq!(timestamp, 42),
            other => panic!("unexpected reply: {:?}", other),
        }

        // 2. Untrusted client is rejected during handshake / first read
        let untrusted_connector = TlsTransport::connector(&untrusted_id, &client_known).unwrap();
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut rejected_stream) =
            TlsTransport::connect(&untrusted_connector, tcp2, "localhost").await
        {
            assert!(
                rejected_stream.recv_msg().await.is_err(),
                "untrusted client must fail on server alert"
            );
        }

        // 3. Client with wrong server fingerprint rejects server immediately
        let wrong_pin_connector =
            TlsTransport::connector_for_fingerprint(&trusted_id, &untrusted_id.fingerprint)
                .unwrap();
        let tcp3 = TcpStream::connect(addr).await.unwrap();
        let client_err = TlsTransport::connect(&wrong_pin_connector, tcp3, "localhost").await;
        assert!(
            client_err.is_err(),
            "client must reject untrusted server cert"
        );

        server_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }
}
