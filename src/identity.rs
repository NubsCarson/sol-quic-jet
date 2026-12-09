use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ed25519_dalek::SigningKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as RustlsError, NamedGroup, SignatureScheme};

/// Exact ALPN protocol identifier required by Agave and Firedancer Solana TPU QUIC servers.
pub const SOLANA_TPU_ALPN: &[u8] = b"solana-tpu";

/// PKCS#8 v1 Ed25519 private key DER prefix (16 bytes) followed by 32-byte Ed25519 secret seed.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Exact 100-byte X.509 certificate DER prefix matching `solana_tls_utils::new_dummy_x509_certificate`
/// and `rpcpool/yellowstone-jet` (`crates/tpu-client/src/identity.rs`).
const CERT_DER_PREFIX: [u8; 100] = [
    0x30, 0x81, 0xf6, 0x30, 0x81, 0xa9, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x16, 0x31, 0x14,
    0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, 0x53, 0x6f, 0x6c, 0x61, 0x6e, 0x61, 0x20,
    0x6e, 0x6f, 0x64, 0x65, 0x30, 0x20, 0x17, 0x0d, 0x37, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x34, 0x30, 0x39, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x00, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
    0x70, 0x03, 0x21, 0x00,
];

/// Exact 117-byte X.509 extension + Ed25519 signature algorithm + 64-byte dummy signature
/// matching `solana_tls_utils::new_dummy_x509_certificate` and `yellowstone-jet`.
/// Peer identity is authenticated via TLS 1.3 CertificateVerify over the Ed25519 key.
const CERT_DER_EXTENSION: [u8; 117] = [
    0xa3, 0x29, 0x30, 0x27, 0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04, 0x0d,
    0x30, 0x0b, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x0c, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b,
    0x65, 0x70, 0x03, 0x41, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Format the SNI server name expected by Agave / yellowstone-jet (`{ip}.{port}.sol`).
pub fn sni_for_peer(peer: SocketAddr) -> String {
    format!("{}.{}.sol", peer.ip(), peer.port())
}

/// Build the X25519-only `ring` CryptoProvider matching `yellowstone-jet`
/// (avoids oversized post-quantum/multi-group ClientHello packets on Solana TPU).
pub fn solana_crypto_provider() -> Arc<CryptoProvider> {
    // Solana TPU validators use X25519-only TLS 1.3 (no post-quantum ML-KEM), matching yellowstone-jet.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .retain(|kx| kx.name() == NamedGroup::X25519);
    Arc::new(provider)
}

/// Ed25519 identity + Solana TPU X.509 client certificate and PKCS#8 key material.
#[derive(Clone)]
pub struct QuicIdentity {
    signing_key: SigningKey,
    cert_der: Vec<u8>,
    pkcs8_der: Vec<u8>,
}

impl std::fmt::Debug for QuicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicIdentity")
            .field("pubkey", &self.pubkey_bs58())
            .field("cert_der_len", &self.cert_der.len())
            .finish()
    }
}

impl QuicIdentity {
    /// Generate a fresh random Ed25519 identity and Solana-compatible X.509 certificate.
    pub fn generate_random() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing_key)
    }

    /// Construct a Solana TPU X.509 certificate and PKCS#8 private key from an Ed25519 SigningKey.
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let secret = signing_key.to_bytes();
        let pubkey = signing_key.verifying_key().to_bytes();

        let mut pkcs8_der = Vec::with_capacity(PKCS8_PREFIX.len() + secret.len());
        pkcs8_der.extend_from_slice(&PKCS8_PREFIX);
        pkcs8_der.extend_from_slice(&secret);

        let mut cert_der =
            Vec::with_capacity(CERT_DER_PREFIX.len() + pubkey.len() + CERT_DER_EXTENSION.len());
        cert_der.extend_from_slice(&CERT_DER_PREFIX);
        cert_der.extend_from_slice(&pubkey);
        cert_der.extend_from_slice(&CERT_DER_EXTENSION);

        debug_assert_eq!(pkcs8_der.len(), 48);
        debug_assert_eq!(cert_der.len(), 249);

        Self {
            signing_key,
            cert_der,
            pkcs8_der,
        }
    }

    /// Load an Ed25519 keypair from a standard Solana CLI JSON file (64-byte array).
    pub fn from_solana_keypair_file(path: &Path) -> Result<Self> {
        let signing_key = load_solana_keypair(path)?;
        Ok(Self::from_signing_key(signing_key))
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn pubkey_bs58(&self) -> String {
        bs58::encode(self.pubkey_bytes()).into_string()
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Build a `quinn` TLS 1.3 client crypto config matching Agave and `yellowstone-jet`:
    /// - X25519-only ring provider
    /// - Custom `SkipServerVerification` (Solana validators present self-signed Ed25519 dummy certs)
    /// - Ed25519 client certificate auth (peer identity)
    /// - ALPN `b"solana-tpu"`
    /// - `enable_early_data = false`
    pub fn build_client_crypto_config(&self) -> Result<QuicClientConfig> {
        let provider = solana_crypto_provider();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("configure TLS 1.3 client versions")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification(provider)))
            .with_client_auth_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone())),
            )
            .context("configure Ed25519 client auth cert")?;

        tls.enable_early_data = false;
        tls.alpn_protocols = vec![SOLANA_TPU_ALPN.to_vec()];

        QuicClientConfig::try_from(tls).context("build quinn QuicClientConfig")
    }

    /// Build a `quinn` TLS 1.3 server crypto config for local mock TPU QUIC validators in `bench`.
    pub fn build_mock_server_crypto_config(&self) -> Result<QuicServerConfig> {
        let provider = solana_crypto_provider();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("configure TLS 1.3 server versions")?
            .with_client_cert_verifier(Arc::new(SkipClientVerification(provider)))
            .with_single_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone())),
            )
            .context("configure Ed25519 server cert")?;

        tls.alpn_protocols = vec![SOLANA_TPU_ALPN.to_vec()];

        QuicServerConfig::try_from(tls).context("build quinn QuicServerConfig")
    }
}

/// Load a standard Solana CLI keypair JSON file (`[u8; 64]`, secret seed + public key).
pub fn load_solana_keypair(path: &Path) -> Result<SigningKey> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read Solana keypair file {}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text)
        .with_context(|| format!("parse JSON array in {}", path.display()))?;
    if bytes.len() != 64 {
        bail!(
            "expected 64-byte Solana keypair array in {}, got {} bytes",
            path.display(),
            bytes.len()
        );
    }
    let seed: [u8; 32] = bytes[0..32].try_into().expect("32 bytes");
    let signing_key = SigningKey::from_bytes(&seed);
    let derived_pub = signing_key.verifying_key().to_bytes();
    if derived_pub != bytes[32..64] {
        bail!(
            "public key mismatch in Solana keypair file {}",
            path.display()
        );
    }
    Ok(signing_key)
}

/// Custom rustls server certificate verifier matching Agave / yellowstone-jet.
/// Solana validators serve self-signed dummy Ed25519 certificates.
#[derive(Debug)]
struct SkipServerVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Custom rustls client certificate verifier for the local mock TPU validator in `bench`.
/// Accepts Solana self-signed Ed25519 client certs while still cryptographically verifying
/// the TLS 1.3 handshake signature against the client certificate's public key.
#[derive(Debug)]
struct SkipClientVerification(Arc<CryptoProvider>);

impl ClientCertVerifier for SkipClientVerification {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, RustlsError> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_identity_builds_valid_solana_cert_and_configs() {
        let id = QuicIdentity::generate_random();
        assert_eq!(id.cert_der().len(), 249);
        // Pubkey sits at exact offset 100..132 in the DER cert.
        assert_eq!(&id.cert_der()[100..132], &id.pubkey_bytes());
        // Both client and server QUIC crypto configs build cleanly with TLS 1.3 + X25519 + Ed25519.
        id.build_client_crypto_config().unwrap();
        id.build_mock_server_crypto_config().unwrap();
    }

    #[test]
    fn sni_matches_agave_format() {
        let peer: SocketAddr = "198.51.100.42:8009".parse().unwrap();
        assert_eq!(sni_for_peer(peer), "198.51.100.42.8009.sol");
    }
}
