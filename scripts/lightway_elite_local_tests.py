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
    assert!(matches!(seen_a, Some(AuthMethod::Token { ref token }) if token == "LET ME IN"));
    assert!(matches!(seen_b, Some(AuthMethod::Token { ref token }) if token == "LET ME IN"));
}
'''
test_file.write_text(s)
print("Installed strict synthetic token rejection + two concurrent local tunnel tests.")
