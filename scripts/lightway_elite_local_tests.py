#!/usr/bin/env python3
"""Install strict local-only integration probes into a DISPOSABLE Lightway clone.

This modifies only /tmp/lightway test fixtures; NEVER the vendor repository.
The upstream test authenticator accepts arbitrary tokens: tighten it for
negative authorization tests, and add concurrency/isolation checks.
"""
from pathlib import Path
import sys

root = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/lightway").resolve()
assert str(root).startswith("/tmp/"), "Refusing to alter a non-temporary checkout"
auth_file = root / "lightway-core/tests/common/connection.rs"
test_file = root / "lightway-core/tests/connection.rs"
auth = auth_file.read_text()
old = """    fn authorize_token(&self, _token: &str, _app_state: &mut ConnectionTicker) -> ServerAuthResult {
        ServerAuthResult::Granted {"""
new = """    fn authorize_token(&self, token: &str, _app_state: &mut ConnectionTicker) -> ServerAuthResult {
        if token != "LET ME IN" {
            return ServerAuthResult::Denied;
        }
        ServerAuthResult::Granted {"""
assert auth.count(old) == 1, "Upstream auth fixture changed; review required"
auth_file.write_text(auth.replace(old, new))
s = test_file.read_text()
assert "async fn elite_concurrent_independent_local_tunnels" not in s
s += r'''

// Additional local-only probes installed by Watch-Dawg research runner.
// These test a tightened, synthetic authenticator, NOT ExpressVPN production policy.
#[tokio::test]
async fn elite_strict_token_authorization_rejects_bad_inputs() {
    let auth = TestAuth::default();
    let (mut ticker, _task) = ConnectionTicker::new();
    for token in ["", "WRONG", "let me in", "LET ME IN\\0", "LET ME IN "] {
        let result = auth.authorize(
            &AuthMethod::Token { token: token.to_string() },
            &mut ticker,
        );
        assert!(matches!(result, ServerAuthResult::Denied), "unexpected accepted token");
    }
    let ok = auth.authorize(
        &AuthMethod::Token { token: "LET ME IN".to_string() },
        &mut ticker,
    );
    assert!(matches!(ok, ServerAuthResult::Granted { .. }));
}

#[tokio::test]
async fn elite_concurrent_independent_local_tunnels() {
    let (c1, s1) = UnixDatagram::pair().unwrap();
    let (c2, s2) = UnixDatagram::pair().unwrap();
    // Unique local sockets, independent TLS sessions, distinct test authenticators.
    let pqc = PQCrypto { server_pqc: false, keyshare: None };
    let (a, b) = tokio::join!(
        run_test(None, pqc, Arc::new(TestDatagramSock(s1)),
            Arc::new(TestDatagramSock(c1)), false, false, false),
        run_test(None, pqc, Arc::new(TestDatagramSock(s2)),
            Arc::new(TestDatagramSock(c2)), false, false, false),
    );
    let seen_a = a.lock().unwrap().clone();
    let seen_b = b.lock().unwrap().clone();
    assert!(seen_a.is_some(), "first tunnel did not invoke authentication");
    assert!(seen_b.is_some(), "second tunnel did not invoke authentication");
}
'''
s += r'''
#[tokio::test]
async fn elite_cross_session_ciphertext_rejected() {
    // Two independent DTLS sessions and server connections; network is strictly
    // local UnixDatagram. Capture a legitimate encrypted packet from A and
    // feed it to B; B must neither adopt A's session ID nor deliver data.
    let (ca, sa) = UnixDatagram::pair().unwrap();
    let (cb, sb) = UnixDatagram::pair().unwrap();
    let ca = Arc::new(TestDatagramSock(ca));
    let cb = Arc::new(TestDatagramSock(cb));
    let sa = Arc::new(TestDatagramSock(sa));
    let sb = Arc::new(TestDatagramSock(sb));
    let (txa, rxa) = oneshot::channel();
    let (txb, rxb) = oneshot::channel();
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert_a, key_a) = pki.server_secrets();
    let (cert_b, key_b) = pki.server_secrets();
    let pqc = PQCrypto { server_pqc: false, keyshare: None };
    let server_a = server(sa, TestServerConfig {
        auth: Arc::new(TestAuth::default()), pqc, expresslane: None,
        conn_out: Some(txa), metrics: None, expresslane_cb: None,
        cert: cert_a, key: key_a,
    });
    let server_b = server(sb, TestServerConfig {
        auth: Arc::new(TestAuth::default()), pqc, expresslane: None,
        conn_out: Some(txb), metrics: None, expresslane_cb: None,
        cert: cert_b, key: key_b,
    });
    let clients = async move {
        let server_a_conn = rxa.await.unwrap();
        let server_b_conn = rxb.await.unwrap();
        let make_client = |sock: Arc<TestDatagramSock>| {
            let (tun, rx) = ChannelTun::new();
            let (ticker, task) = ConnectionTicker::new();
            let conn = ClientContextBuilder::new(
                Arc::new(TlsClientFactory::builder(sock.connection_type(), pki.root_ca()).unwrap().build()),
                Some(Arc::new(tun)), Arc::new(Client), connection_ticker_cb,
            ).build().start_connect(sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
            .unwrap().with_auth_token("LET ME IN").connect(ConnectionState {ticker}).unwrap();
            (Arc::new(Mutex::new(conn)), task, rx)
        };
        let (a, ticker_a, _rx_a) = make_client(ca.clone());
        let (b, ticker_b, mut rx_b) = make_client(cb.clone());
        let mut tasks = JoinSet::new();
        ticker_a.spawn_in(Arc::downgrade(&a), &mut tasks);
        ticker_b.spawn_in(Arc::downgrade(&b), &mut tasks);
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(20));
        let mut capture = false;
        let mut verified = false;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if !capture
                        && a.lock().unwrap().state() == State::Online
                        && b.lock().unwrap().state() == State::Online
                        && server_a_conn.lock().unwrap().state() == State::Online
                        && server_b_conn.lock().unwrap().state() == State::Online
                    {
                        capture = true;
                        server_a_conn.lock().unwrap().keepalive().unwrap();
                    }
                }
                readable = ca.readable() => {
                    readable.unwrap();
                    let mut raw = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    if ca.try_recv_buf(&mut raw).unwrap_or(0) == 0 {continue;}
                    if capture && !verified {
                        let before_id = b.lock().unwrap().session_id();
                        let mut intercepted = raw.clone();
                        let mut other = b.lock().unwrap();
                        let n = other.outside_data_received(OutsidePacket::Wire(&mut intercepted));
                        // Wrong-session record must not yield accepted application frames.
                        assert!(n.is_err() || matches!(n, Ok(0)),
                            "cross-session encrypted record was accepted by session B: {n:?}");
                        assert_eq!(other.session_id(), before_id,
                            "session B adopted a foreign session ID");
                        assert_eq!(other.state(), State::Online,
                            "foreign ciphertext disrupted active session B");
                        drop(other);
                        assert!(rx_b.try_recv().is_err(), "foreign data delivered into B's tunnel");
                        verified = true;
                    }
                    let _ = a.lock().unwrap().outside_data_received(OutsidePacket::Wire(&mut raw));
                    if verified {break;}
                }
                readable = cb.readable() => {
                    readable.unwrap();
                    let mut raw = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    if cb.try_recv_buf(&mut raw).unwrap_or(0) == 0 {continue;}
                    let _ = b.lock().unwrap().outside_data_received(OutsidePacket::Wire(&mut raw));
                }
            }
        }
        a.lock().unwrap().disconnect().unwrap();
        b.lock().unwrap().disconnect().unwrap();
    };
    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()), async move {
            tokio::join!(server_a, server_b, clients)
        }
    ).await.expect("cross-session ciphertext simulation timed out");
}
'''
s += r'''
#[tokio::test]
async fn elite_failure_disconnect_denies_late_inside_and_outside_data() {
    // Simulated transport failure before the handshake finishes. All traffic
    // after the local shutdown must be denied, not accidentally treated as online.
    let (client_sock, _server_sock) = UnixStream::pair().expect("local sockets");
    let client_sock = Arc::new(TestStreamSock(client_sock));
    let ca_cert = TestPki::get_valid(2, RsaKeySize::_2048).root_ca();
    let (ticker, _task) = ConnectionTicker::new();
    let (tun, mut rx) = ChannelTun::new();
    let mut conn = ClientContextBuilder::new(
        Arc::new(TlsClientFactory::builder(client_sock.connection_type(), ca_cert).unwrap().build()),
        Some(Arc::new(tun)), Arc::new(Client), connection_ticker_cb,
    ).build().start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap().with_auth_token("LET ME IN")
    .connect(ConnectionState { ticker }).unwrap();
    assert_eq!(conn.state(), State::Connecting);
    conn.disconnect().expect("controlled failure shutdown");
    assert_eq!(conn.state(), State::Disconnected);
    let before = conn.session_id();
    let mut inside = BytesMut::from(&b"synthetic-late-frame"[..]);
    assert!(matches!(conn.inside_data_received(&mut inside), Err(ConnectionError::Disconnected)));
    assert!(matches!(conn.send_to_inside(inside), Err(ConnectionError::InvalidState)));
    let mut outside = BytesMut::from(&[0u8; 32][..]);
    assert!(matches!(conn.outside_data_received(OutsidePacket::Wire(&mut outside)),
        Err(ConnectionError::Disconnected)));
    assert_eq!(conn.session_id(), before, "failed session changed identity");
    assert!(rx.try_recv().is_err(), "late post-failure data reached tunnel");
}

#[tokio::test]
async fn elite_failure_repeated_disconnect_cannot_reopen_session() {
    let (client_sock, _server_sock) = UnixStream::pair().expect("local sockets");
    let client_sock = Arc::new(TestStreamSock(client_sock));
    let ca_cert = TestPki::get_valid(2, RsaKeySize::_2048).root_ca();
    let (ticker, _task) = ConnectionTicker::new();
    let mut conn = ClientContextBuilder::new(
        Arc::new(TlsClientFactory::builder(client_sock.connection_type(), ca_cert).unwrap().build()),
        None, Arc::new(Client), connection_ticker_cb,
    ).build().start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap().with_auth_token("LET ME IN")
    .connect(ConnectionState { ticker }).unwrap();
    conn.disconnect().unwrap();
    assert!(matches!(conn.disconnect(), Err(ConnectionError::InvalidState)));
    assert!(matches!(conn.connection_tick(), Err(ConnectionError::Disconnected)));
    assert_eq!(conn.state(), State::Disconnected);
}
'''
# Add revocable authentication state only to this temporary test fixture.

auth = auth_file.read_text()
# Instrument the disposable test authenticator with a revocable handle.
# Production Lightway code is not modified.
assert "pub struct TestAuth {" in auth
assert "pub struct TestAuthHandle;" in auth
auth = auth.replace("    last_method: Arc<Mutex<Option<AuthMethod>>>,", """    last_method: Arc<Mutex<Option<AuthMethod>>>,
    revoked: Arc<std::sync::atomic::AtomicBool>,""")
auth = auth.replace("            handle: Some(Box::new(TestAuthHandle)),", """            handle: Some(Box::new(TestAuthHandle(self.revoked.clone()))),""")
auth = auth.replace("pub struct TestAuthHandle;", """pub struct TestAuthHandle(pub Arc<std::sync::atomic::AtomicBool>);""")
auth = auth.replace("    fn expired(&self) -> bool {\n        false\n    }", """    fn expired(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }""")
auth = auth.replace("impl TestAuth {\n", """impl TestAuth {
    pub fn revoke(&self) {
        self.revoked.store(true, std::sync::atomic::Ordering::SeqCst);
    }
""")
auth_file.write_text(auth)

s += r'''

fn host_disconnect_if_auth_expired(
    connection: &mut Connection<ConnectionTicker>,
) -> ConnectionResult<bool> {
    if connection.authentication_expired()? {
        connection.disconnect()?;
        return Ok(true);
    }
    Ok(false)
}

#[tokio::test]
async fn elite_post_online_revocation_is_enforced_by_host() {
    // Two real local DTLS endpoints. The host detects expiry and disconnects.
    // This measures the host integration contract, not an automatic library policy.
    let (client_sock, server_sock) = UnixDatagram::pair().unwrap();
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));
    let (conn_tx, conn_rx) = oneshot::channel();
    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let srv = tokio::spawn(server(server_sock.clone(), TestServerConfig {
        auth: auth.clone(),
        pqc: PQCrypto { server_pqc: false, keyshare: None },
        expresslane: None, conn_out: Some(conn_tx),
        metrics: None, expresslane_cb: None, cert, key,
    }));
    let server_conn = conn_rx.await.unwrap();
    let (tun, mut inside_rx) = ChannelTun::new();
    let (ticker, tick_task) = ConnectionTicker::new();
    let mut client = ClientContextBuilder::new(
        Arc::new(TlsClientFactory::builder(client_sock.connection_type(), pki.root_ca()).unwrap().build()),
        Some(Arc::new(tun)), Arc::new(Client), connection_ticker_cb,
    ).build().start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap().with_auth_token("LET ME IN")
    .connect(ConnectionState { ticker }).unwrap();
    let client = Arc::new(Mutex::new(client));
    let mut tasks = JoinSet::new();
    tick_task.spawn_in(Arc::downgrade(&client), &mut tasks);
    tokio::time::timeout(std::time::Duration::from_millis(get_test_timeout()), async {
        loop {
            if client.lock().unwrap().state() == State::Online
                && server_conn.lock().unwrap().state() == State::Online {break;}
            client_sock.readable().await.unwrap();
            let mut bytes = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
            match client_sock.try_recv_buf(&mut bytes) {
                Ok(n) if n > 0 => {
                    client.lock().unwrap().outside_data_received(OutsidePacket::Wire(&mut bytes)).unwrap();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => {}
            }
        }
    }).await.expect("authenticated connection never reached online");
    assert_eq!(server_conn.lock().unwrap().authentication_expired().unwrap(), false);
    assert!(!host_disconnect_if_auth_expired(&mut server_conn.lock().unwrap()).unwrap(), "valid session unexpectedly disconnected");
    // Key/session boundary: rotation must be allowed for a valid online user.
    let initial_id = server_conn.lock().unwrap().session_id();
    let live_rotation = server_conn.lock().unwrap().rotate_session_id().unwrap();
    assert_ne!(live_rotation, initial_id, "expected a new pending ID");
    // Simulate an interrupted host read loop while the client remains online.
    // Client emits genuine authenticated ciphertext; hold it until recovery.
    srv.abort();
    let _ = srv.await;
    client.lock().unwrap().keepalive().unwrap();
    let mut buffered_ciphertext = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
    tokio::time::timeout(std::time::Duration::from_millis(get_test_timeout()), async {
        loop {
            server_sock.readable().await.unwrap();
            match server_sock.try_recv_buf(&mut buffered_ciphertext) {
                Ok(n) if n > 0 => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {},
                other => panic!("failed to capture locally buffered ciphertext: {other:?}"),
            }
        }
    }).await.expect("no buffered ciphertext during simulated outage");
    assert!(!buffered_ciphertext.is_empty(), "no recovery payload was captured");
    auth.revoke();
    let mut server = server_conn.lock().unwrap();
    assert!(server.authentication_expired().unwrap(), "revocation not reported");
    // Expiration is a query; the host must explicitly enforce it.
    assert_eq!(server.state(), State::Online, "unexpected automatic revocation");
    assert!(host_disconnect_if_auth_expired(&mut server).unwrap(), "host failed to enforce revocation");
    assert_eq!(server.state(), State::Disconnected);
    // A host that checks expiry before session operations must never
    // schedule a fresh key/session transition for a revoked connection.
    let pending_after_revocation = server.pending_session_id();
    assert_eq!(pending_after_revocation, Some(live_rotation));
    // Do not call raw rotate_session_id after disconnect: that method is a
    // transport primitive and is not itself an authorization guard.
    assert!(host_disconnect_if_auth_expired(&mut server).is_err(),
        "guard should fail closed on a disconnected session");
    let id = server.session_id();
    // Replay genuinely encrypted queued client traffic at the recovery boundary.
    // Host revoked the session before handing the buffered record to Lightway.
    let mut late = buffered_ciphertext;
    assert!(matches!(server.outside_data_received(OutsidePacket::Wire(&mut late)),
        Err(ConnectionError::Disconnected)));
    assert_eq!(server.session_id(), id);
    assert!(inside_rx.try_recv().is_err(), "post-revocation tunnel data");
    drop(server);
    // The simulated host read-loop was already stopped and joined.
}
'''
test_file.write_text(s)
print("Installed strict synthetic token rejection + two concurrent local tunnel tests.")
