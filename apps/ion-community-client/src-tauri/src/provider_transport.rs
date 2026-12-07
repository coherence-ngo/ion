use ion_client_engine::{
    MAX_PROVIDER_DOCUMENT_BYTES, VerifiedProviderManifest, remote_https_provider_hostname,
    verify_remote_provider_manifest, verify_remote_provider_manifest_selection,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use super::NativeOperationFailure;

const REMOTE_PROVIDER_PORT: u16 = 443;
const MAX_REMOTE_DNS_ADDRESSES: usize = 8;
const MAX_REMOTE_DNS_WORKERS: usize = 2;
const MAX_REMOTE_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REMOTE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
static ACTIVE_REMOTE_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
pub(super) struct RemoteProviderAnchor {
    selected_manifest_bytes: Vec<u8>,
    selected_manifest_sha256: String,
    endpoint_origin: String,
    hostname: String,
    provider_id: String,
    manifest_id: String,
    provider_public_key_hex: String,
    provider_public_key_sha256: String,
}

impl RemoteProviderAnchor {
    pub(super) fn from_selected_manifest(bytes: &[u8]) -> Result<Self, NativeOperationFailure> {
        if bytes.is_empty() || bytes.len() > MAX_PROVIDER_DOCUMENT_BYTES {
            return Err(NativeOperationFailure::new(
                "remote_provider_manifest_input_rejected",
            ));
        }
        let verified = verify_remote_provider_manifest_selection(bytes)
            .map_err(|_| NativeOperationFailure::new("remote_provider_manifest_input_rejected"))?;
        let snapshot = verified.snapshot();
        let hostname = remote_https_provider_hostname(&snapshot.endpoint)
            .ok_or_else(|| NativeOperationFailure::new("remote_provider_manifest_input_rejected"))?
            .to_owned();
        Ok(Self {
            selected_manifest_bytes: bytes.to_vec(),
            selected_manifest_sha256: lower_sha256(bytes),
            endpoint_origin: snapshot.endpoint.clone(),
            hostname,
            provider_id: snapshot.provider_id.clone(),
            manifest_id: snapshot.manifest_id.clone(),
            provider_public_key_hex: snapshot.provider_public_key_hex.clone(),
            provider_public_key_sha256: lower_sha256(verified.public_key()),
        })
    }

    pub(super) fn endpoint_origin(&self) -> &str {
        &self.endpoint_origin
    }

    pub(super) fn selected_manifest_sha256(&self) -> &str {
        &self.selected_manifest_sha256
    }

    pub(super) fn selected_manifest_byte_length(&self) -> usize {
        self.selected_manifest_bytes.len()
    }

    pub(super) fn provider_public_key_sha256(&self) -> &str {
        &self.provider_public_key_sha256
    }

    pub(super) fn verify_live_manifest(
        &self,
        bytes: &[u8],
    ) -> Result<VerifiedProviderManifest, NativeOperationFailure> {
        let live = verify_remote_provider_manifest(bytes, &self.endpoint_origin)
            .map_err(|_| NativeOperationFailure::new("remote_provider_manifest_rejected"))?;
        let snapshot = live.snapshot();
        if snapshot.endpoint != self.endpoint_origin
            || snapshot.provider_id != self.provider_id
            || snapshot.manifest_id != self.manifest_id
            || snapshot.provider_public_key_hex != self.provider_public_key_hex
            || live.public_key().as_slice()
                != hex_public_key(&self.provider_public_key_hex)
                    .ok_or_else(|| {
                        NativeOperationFailure::new("remote_provider_manifest_rejected")
                    })?
                    .as_slice()
        {
            return Err(NativeOperationFailure::new(
                "remote_provider_manifest_substitution",
            ));
        }
        Ok(live)
    }
}

pub(super) struct RemoteProviderState {
    selected: Mutex<Option<RemoteProviderAnchor>>,
    operation_active: Arc<AtomicBool>,
}

impl Default for RemoteProviderState {
    fn default() -> Self {
        Self {
            selected: Mutex::new(None),
            operation_active: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl RemoteProviderState {
    pub(super) fn replace(
        &self,
        anchor: RemoteProviderAnchor,
    ) -> Result<(), NativeOperationFailure> {
        let mut selected = self
            .selected
            .lock()
            .map_err(|_| NativeOperationFailure::new("remote_provider_state_unavailable"))?;
        *selected = Some(anchor);
        Ok(())
    }

    pub(super) fn clear(&self) -> Result<(), NativeOperationFailure> {
        let mut selected = self
            .selected
            .lock()
            .map_err(|_| NativeOperationFailure::new("remote_provider_state_unavailable"))?;
        *selected = None;
        Ok(())
    }

    pub(super) fn selected(&self) -> Result<RemoteProviderAnchor, NativeOperationFailure> {
        self.selected
            .lock()
            .map_err(|_| NativeOperationFailure::new("remote_provider_state_unavailable"))?
            .clone()
            .ok_or_else(|| NativeOperationFailure::new("remote_provider_not_selected"))
    }

    pub(super) fn begin_operation(
        &self,
    ) -> Result<RemoteProviderOperationPermit, NativeOperationFailure> {
        self.operation_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| NativeOperationFailure::new("remote_provider_operation_in_progress"))?;
        Ok(RemoteProviderOperationPermit {
            _inner: Arc::new(RemoteProviderOperationPermitInner {
                active: Arc::clone(&self.operation_active),
            }),
        })
    }
}

struct RemoteProviderOperationPermitInner {
    active: Arc<AtomicBool>,
}

impl Drop for RemoteProviderOperationPermitInner {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
pub(super) struct RemoteProviderOperationPermit {
    _inner: Arc<RemoteProviderOperationPermitInner>,
}

pub(super) struct RemoteProviderOperation {
    anchor: RemoteProviderAnchor,
    client: reqwest::blocking::Client,
}

impl RemoteProviderOperation {
    pub(super) fn begin(
        anchor: RemoteProviderAnchor,
        timeout: Duration,
        _permit: &RemoteProviderOperationPermit,
    ) -> Result<Self, NativeOperationFailure> {
        if timeout.is_zero() {
            return Err(NativeOperationFailure::new(
                "remote_provider_deadline_exceeded",
            ));
        }
        let addresses = resolve_public_addresses(&anchor.hostname, timeout)?;
        let client = build_remote_client(&anchor.hostname, &addresses, timeout)?;
        Ok(Self { anchor, client })
    }

    pub(super) fn anchor(&self) -> &RemoteProviderAnchor {
        &self.anchor
    }

    pub(super) fn client(&self) -> &reqwest::blocking::Client {
        &self.client
    }
}

pub(super) fn resolve_public_addresses(
    hostname: &str,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, NativeOperationFailure> {
    let wait = timeout.min(MAX_REMOTE_DNS_TIMEOUT);
    if wait.is_zero() {
        return Err(NativeOperationFailure::new(
            "remote_provider_deadline_exceeded",
        ));
    }
    let worker_slot = RemoteDnsWorkerSlot::acquire()?;
    let hostname = hostname.to_owned();
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("ion-remote-provider-dns".to_owned())
        .spawn(move || {
            let _worker_slot = worker_slot;
            let result = (hostname.as_str(), REMOTE_PROVIDER_PORT)
                .to_socket_addrs()
                .map_err(|_| ())
                .and_then(|resolved| validate_resolved_addresses(resolved).map_err(|_| ()));
            let _ = sender.send(result);
        })
        .map_err(|_| NativeOperationFailure::new("remote_provider_dns_rejected"))?;
    match receiver.recv_timeout(wait) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(())) => Err(NativeOperationFailure::new("remote_provider_dns_rejected")),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(NativeOperationFailure::new(
            "remote_provider_deadline_exceeded",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(NativeOperationFailure::new("remote_provider_dns_rejected"))
        }
    }
}

struct RemoteDnsWorkerSlot;

impl RemoteDnsWorkerSlot {
    fn acquire() -> Result<Self, NativeOperationFailure> {
        let mut active = ACTIVE_REMOTE_DNS_WORKERS.load(Ordering::Acquire);
        loop {
            if active >= MAX_REMOTE_DNS_WORKERS {
                return Err(NativeOperationFailure::new("remote_provider_dns_rejected"));
            }
            match ACTIVE_REMOTE_DNS_WORKERS.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(observed) => active = observed,
            }
        }
    }
}

impl Drop for RemoteDnsWorkerSlot {
    fn drop(&mut self) {
        ACTIVE_REMOTE_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn validate_resolved_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, NativeOperationFailure> {
    let mut accepted = BTreeSet::new();
    for address in addresses {
        if address.port() != REMOTE_PROVIDER_PORT || !is_public_address(address.ip()) {
            return Err(NativeOperationFailure::new("remote_provider_dns_rejected"));
        }
        accepted.insert(address);
        if accepted.len() > MAX_REMOTE_DNS_ADDRESSES {
            return Err(NativeOperationFailure::new("remote_provider_dns_rejected"));
        }
    }
    if accepted.is_empty() {
        return Err(NativeOperationFailure::new("remote_provider_dns_rejected"));
    }
    Ok(accepted.into_iter().collect())
}

fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !matches!(
        (a, b, c),
        (0, _, _)
            | (10, _, _)
            | (100, 64..=127, _)
            | (127, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0)
            | (192, 0, 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=239, _, _)
            | (240..=255, _, _)
    )
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    if !is_allocated_global_unicast_ipv6(address) {
        return false;
    }
    !(segments[0] == 0x2001 && segments[1] == 0x0db8)
}

fn is_allocated_global_unicast_ipv6(address: Ipv6Addr) -> bool {
    // Conservative snapshot of IANA's allocated global-unicast registry,
    // reviewed 2025-10-10. Unlisted 2000::/3 space remains reserved and is
    // rejected until a reviewed client release updates this table.
    [
        (Ipv6Addr::new(0x2001, 0x0200, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x0400, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x0600, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x0800, 0, 0, 0, 0, 0, 0), 22),
        (Ipv6Addr::new(0x2001, 0x0c00, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x0e00, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x1200, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x1400, 0, 0, 0, 0, 0, 0), 22),
        (Ipv6Addr::new(0x2001, 0x1800, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x1a00, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x1c00, 0, 0, 0, 0, 0, 0), 22),
        (Ipv6Addr::new(0x2001, 0x2000, 0, 0, 0, 0, 0, 0), 19),
        (Ipv6Addr::new(0x2001, 0x4000, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4200, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4400, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4600, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4800, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4a00, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x4c00, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0x5000, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0x2001, 0x8000, 0, 0, 0, 0, 0, 0), 19),
        (Ipv6Addr::new(0x2001, 0xa000, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0x2001, 0xb000, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0x2003, 0, 0, 0, 0, 0, 0, 0), 18),
        (Ipv6Addr::new(0x2400, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2410, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2600, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2610, 0, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2620, 0, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2630, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2800, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2a00, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2a10, 0, 0, 0, 0, 0, 0, 0), 12),
        (Ipv6Addr::new(0x2c00, 0, 0, 0, 0, 0, 0, 0), 12),
    ]
    .into_iter()
    .any(|(prefix, bits)| ipv6_has_prefix(address, prefix, bits))
}

fn ipv6_has_prefix(address: Ipv6Addr, prefix: Ipv6Addr, bits: u32) -> bool {
    let mask = u128::MAX << (128 - bits);
    u128::from(address) & mask == u128::from(prefix) & mask
}

fn remote_client_builder(
    hostname: &str,
    addresses: &[SocketAddr],
    timeout: Duration,
    roots: impl IntoIterator<Item = reqwest::Certificate>,
) -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .no_hickory_dns()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .https_only(true)
        .tls_certs_only(roots)
        .tls_version_min(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(timeout.min(REMOTE_CONNECT_TIMEOUT))
        .timeout(timeout.min(REMOTE_REQUEST_TIMEOUT))
        .resolve_to_addrs(hostname, addresses)
}

pub(super) fn build_remote_client(
    hostname: &str,
    addresses: &[SocketAddr],
    timeout: Duration,
) -> Result<reqwest::blocking::Client, NativeOperationFailure> {
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| {
            reqwest::Certificate::from_der(der.as_ref())
                .map_err(|_| NativeOperationFailure::new("remote_provider_trust_roots_unavailable"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if roots.is_empty() {
        return Err(NativeOperationFailure::new(
            "remote_provider_trust_roots_unavailable",
        ));
    }
    remote_client_builder(hostname, addresses, timeout, roots)
        .build()
        .map_err(|_| NativeOperationFailure::new("remote_provider_transport_unavailable"))
}

#[cfg(test)]
fn build_remote_client_with_test_root(
    hostname: &str,
    addresses: &[SocketAddr],
    timeout: Duration,
    root: reqwest::Certificate,
) -> Result<reqwest::blocking::Client, NativeOperationFailure> {
    remote_client_builder(hostname, addresses, timeout, [root])
        .build()
        .map_err(|_| NativeOperationFailure::new("remote_provider_transport_unavailable"))
}

fn lower_sha256(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut value = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut value, "{byte:02x}").expect("writing to String is infallible");
    }
    value
}

fn hex_public_key(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = lower_hex_nibble(pair[0])?;
        let low = lower_hex_nibble(pair[1])?;
        bytes[index] = high << 4 | low;
    }
    Some(bytes)
}

const fn lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    use super::*;

    fn socket(value: &str) -> SocketAddr {
        value.parse().expect("test socket address")
    }

    fn spawn_one_shot_tls_server(
        status: u16,
        additional_headers: &'static str,
    ) -> (SocketAddr, reqwest::Certificate, thread::JoinHandle<()>) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["provider.example".to_owned()])
                .expect("generate test TLS identity");
        let certificate: CertificateDer<'static> = cert.der().clone();
        let root = reqwest::Certificate::from_der(certificate.as_ref())
            .expect("test root converts to Reqwest certificate");
        let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("test TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .expect("test TLS certificate and key match");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TLS test server");
        let address = listener.local_addr().expect("TLS test server address");
        let worker = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept one TLS test connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set TLS test read timeout");
            let connection = rustls::ServerConnection::new(Arc::new(server_config))
                .expect("create TLS test connection");
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut request = [0_u8; 4_096];
            if tls.read(&mut request).is_err() {
                return;
            }
            let reason = if status == 200 { "OK" } else { "Found" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\n{additional_headers}Content-Type: application/json\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{{}}\n"
            );
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.flush();
        });
        (address, root, worker)
    }

    #[test]
    fn dns_binding_accepts_a_small_public_set_and_rejects_mixed_or_oversized_sets() {
        assert_eq!(
            validate_resolved_addresses([
                socket("1.1.1.1:443"),
                socket("[2606:4700:4700::1111]:443"),
                socket("1.1.1.1:443"),
            ])
            .expect("public set"),
            vec![socket("1.1.1.1:443"), socket("[2606:4700:4700::1111]:443")]
        );
        assert!(validate_resolved_addresses([]).is_err());
        assert!(
            validate_resolved_addresses([socket("1.1.1.1:443"), socket("127.0.0.1:443")]).is_err()
        );
        assert!(validate_resolved_addresses([socket("1.1.1.1:8443")]).is_err());
        assert!(
            validate_resolved_addresses(
                (1..=9).map(|last| { socket(&format!("8.8.8.{last}:443")) })
            )
            .is_err()
        );
    }

    #[test]
    fn public_address_classifier_rejects_special_and_documentation_ranges() {
        for rejected in [
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.2",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002::1",
            "2001:100::1",
            "2420::1",
            "2640::1",
            "2a20::1",
            "2d00::1",
            "3000::1",
            "3fff::1",
        ] {
            assert!(
                !is_public_address(rejected.parse().expect("test IP")),
                "special address must reject: {rejected}"
            );
        }
        for accepted in [
            "1.1.1.1",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2406:da00::1",
            "2410::1",
            "2606:4700:4700::1111",
            "2610::1",
            "2620::1",
            "2635::1",
            "2a00:1450::1",
            "2a15::1",
        ] {
            assert!(
                is_public_address(accepted.parse().expect("test public IP")),
                "public address must be admitted: {accepted}"
            );
        }
    }

    #[test]
    fn resolver_workers_are_process_bounded_and_release_their_slots() {
        let first = RemoteDnsWorkerSlot::acquire().expect("first resolver slot");
        let second = RemoteDnsWorkerSlot::acquire().expect("second resolver slot");
        assert!(RemoteDnsWorkerSlot::acquire().is_err());
        drop(first);
        drop(RemoteDnsWorkerSlot::acquire().expect("released resolver slot is reusable"));
        drop(second);
    }

    #[test]
    fn tls_client_uses_only_explicit_roots_checks_hostname_and_refuses_redirects() {
        let (address, root, worker) = spawn_one_shot_tls_server(200, "");
        let client = build_remote_client_with_test_root(
            "provider.example",
            &[address],
            Duration::from_secs(5),
            root,
        )
        .expect("build test-root TLS client");
        let response = client
            .get("https://provider.example/v0/manifest")
            .send()
            .expect("trusted exact-host TLS request succeeds");
        assert_eq!(response.status().as_u16(), 200);
        worker.join().expect("trusted TLS server exits");

        let (address, root, worker) = spawn_one_shot_tls_server(200, "");
        let wrong_hostname = build_remote_client_with_test_root(
            "other.example",
            &[address],
            Duration::from_secs(5),
            root,
        )
        .expect("build wrong-hostname TLS client");
        assert!(
            wrong_hostname
                .get("https://other.example/v0/manifest")
                .send()
                .is_err(),
            "the explicit root must not bypass hostname verification"
        );
        worker.join().expect("wrong-hostname TLS server exits");

        let (address, _, worker) = spawn_one_shot_tls_server(200, "");
        let CertifiedKey { cert, .. } =
            generate_simple_self_signed(vec!["unrelated.example".to_owned()])
                .expect("generate unrelated test root");
        let unrelated_root =
            reqwest::Certificate::from_der(cert.der().as_ref()).expect("unrelated root converts");
        let untrusted = build_remote_client_with_test_root(
            "provider.example",
            &[address],
            Duration::from_secs(5),
            unrelated_root,
        )
        .expect("build unrelated-root TLS client");
        assert!(
            untrusted
                .get("https://provider.example/v0/manifest")
                .send()
                .is_err(),
            "the platform trust store must not be merged into explicit roots"
        );
        worker.join().expect("untrusted TLS server exits");

        let (address, root, worker) =
            spawn_one_shot_tls_server(302, "Location: https://redirect.example/substituted\r\n");
        let redirect_client = build_remote_client_with_test_root(
            "provider.example",
            &[address],
            Duration::from_secs(5),
            root,
        )
        .expect("build redirect-refusing TLS client");
        let response = redirect_client
            .get("https://provider.example/v0/manifest")
            .send()
            .expect("redirect response is returned without a second request");
        assert_eq!(response.status().as_u16(), 302);
        assert_eq!(
            response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("https://redirect.example/substituted")
        );
        worker.join().expect("redirect TLS server exits");
    }
}

// Installed communities expose public JSON. This read-only path never carries
// provider credentials or grants a community permission to submit Ion events.
#[tauri::command]
pub(super) async fn community_directory_read(
    origin: String,
    community: Option<String>,
    after: Option<String>,
) -> Result<serde_json::Value, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err("Community installation is available on desktop.".into());
    }
    let host = remote_https_provider_hostname(&origin)
        .ok_or("Use a public HTTPS network address.")?.to_owned();
    let path = match community {
        None if after.is_none() => "/.well-known/ion-communities.json".to_owned(),
        Some(slug) if !slug.is_empty() && slug.len() <= 48
            && slug.split('-').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())) => {
                let mut path = format!("/networks/{slug}/api/asks");
                if let Some(cursor) = after {
                    if cursor.is_empty() || cursor.len() > 100 || !cursor.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
                        return Err("Invalid next page.".into());
                    }
                    path.push_str("?after=");
                    path.push_str(&cursor);
                }
                path
            }
        _ => return Err("Unsupported community address.".into()),
    };
    tauri::async_runtime::spawn_blocking(move || {
        use std::io::Read;
        let timeout = Duration::from_secs(8);
        let addresses = resolve_public_addresses(&host, timeout).map_err(|_| "Network address unavailable.")?;
        let client = build_remote_client(&host, &addresses, timeout).map_err(|_| "Could not connect securely.")?;
        let response = client.get(format!("{origin}{path}")).header("accept", "application/json")
            .send().map_err(|_| "Community is unreachable.")?;
        if response.status().as_u16() != 200 { return Err("The network directory or community is unavailable.".into()); }
        let mut bytes = Vec::new();
        response.take(131_073).read_to_end(&mut bytes).map_err(|_| "Could not read community data.")?;
        if bytes.len() > 131_072 { return Err("Community response is too large.".into()); }
        serde_json::from_slice(&bytes).map_err(|_| "Unsupported community response.".into())
    }).await.map_err(|_| "Community read interrupted.".to_owned())?
}

#[cfg(not(mobile))]
fn community_browser_address(address: &str) -> Result<reqwest::Url, String> {
    let invalid = "This link must be a public HTTPS address.";
    if address.len() > 2048 || address.chars().any(char::is_control) {
        return Err(invalid.into());
    }
    let url = reqwest::Url::parse(address).map_err(|_| invalid)?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
        || url.host_str().is_none()
    {
        return Err(invalid.into());
    }
    Ok(url)
}

// Open user-selected public links in the system browser, outside the custody webview.
#[cfg(not(mobile))]
#[tauri::command]
pub(super) async fn open_community_url(address: String) -> Result<(), String> {
    let url = community_browser_address(&address)?;
    #[cfg(target_os = "macos")]
    let program = "/usr/bin/open";
    #[cfg(target_os = "linux")]
    let program = "xdg-open";
    #[cfg(target_os = "windows")]
    let program = "explorer.exe";
    tauri::async_runtime::spawn_blocking(move || {
        let mut child = std::process::Command::new(program)
            .arg(url.as_str())
            .spawn()
            .map_err(|_| "Your browser could not open this link.")?;
        let status = child.wait().map_err(|_| "The browser did not respond.")?;
        if !cfg!(target_os = "windows") && !status.success() {
            return Err("Your browser could not open this link.".into());
        }
        Ok(())
    }).await.map_err(|_| "Opening the link was interrupted.")?
}

#[cfg(all(test, not(mobile)))]
mod community_browser_tests {
    use super::community_browser_address;
    #[test]
    fn only_https_webpages_are_passed_to_the_browser() {
        assert!(community_browser_address("https://example.org/garden?ask=1").is_ok());
        for bad in ["file:///tmp/test", "ion-receipt://review/", "https://name@example.org/", "https://example.org/\n"] {
            assert!(community_browser_address(bad).is_err());
        }
    }
}
