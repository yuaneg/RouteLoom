use crate::otp;
use anyhow::Result;
// A live tunnel can close without a transport log during sleep.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
pub enum Cause {
    #[default]
    Unknown,
    Network,
    Auth,
    Config,
}
impl Cause {
    pub fn retry(self, established: bool) -> bool {
        self == Self::Network || (established && self == Self::Unknown)
    }
    pub fn observe(&mut self, line: &str) {
        if line.contains("AUTH_FAILED") || line.contains("auth-failure") {
            *self = Self::Auth;
            return;
        }
        if matches!(self, Self::Auth | Self::Config) {
            return;
        }
        if [
            "VERIFY ERROR",
            "VERIFY X509NAME ERROR",
            "VERIFY KU ERROR",
            "VERIFY EKU ERROR",
            "Data channel cipher negotiation failed",
            "certificate verify failed",
            "Options error",
            "Cannot load",
            "AUTH: Received control message: AUTH_PENDING_FAILED",
            "TLS Error: TLS handshake failed due to certificate",
        ]
        .iter()
        .any(|s| line.contains(s))
        {
            *self = Self::Config;
        } else if line.contains("Initialization Sequence Completed") {
            *self = Self::Unknown;
        } else if [
            "Connection reset",
            "Cannot assign requested address",
            "Can't assign requested address",
            "Network dropped connection",
            "TCP: connect to",
            "Connection refused",
            "Connection timed out",
            "Network is unreachable",
            "No route to host",
            "Network is down",
            "RESOLVE: Cannot resolve host address",
            "Inactivity timeout (--ping-restart)",
            "TLS Error: TLS key negotiation failed to occur within",
            "[soft,ping-restart]",
            "[soft,connection-reset]",
            "[soft,connection_timeout]",
            "[soft,connection-failed]",
            "[soft,network-unreachable]",
            "Broken pipe",
            "Operation timed out",
            "Host is down",
        ]
        .iter()
        .any(|s| line.contains(s))
        {
            *self = Self::Network;
        }
    }
}
pub fn fresh_code(
    secret: &str,
    now: u64,
    previous: &Option<(u64, String)>,
) -> Result<Option<String>> {
    if now % 30 >= 25 || previous.as_ref().is_some_and(|(n, _)| now / 30 <= *n) {
        return Ok(None);
    }
    let code = otp(secret, now)?;
    if previous.as_ref().is_some_and(|(_, last)| last == &code) {
        return Ok(None);
    }
    Ok(Some(code))
}
#[test]
fn new_totp_each_attempt() -> Result<()> {
    let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let code = fresh_code(key, 31, &None)?.unwrap();
    let previous = Some((1, code.clone()));
    assert!(fresh_code(key, 35, &previous)?.is_none());
    assert!(fresh_code(key, 59, &None)?.is_none());
    assert_ne!(fresh_code(key, 60, &previous)?.unwrap(), code);
    assert!(fresh_code(key, 31, &Some((0, code)))?.is_none());
    Ok(())
}
#[test]
fn retry_reasons() {
    for (s, c) in [
        ("AUTH_FAILED", Cause::Auth),
        ("Options error: ca", Cause::Config),
        ("SIGTERM[hard,] received", Cause::Unknown),
        ("Connection reset, restarting", Cause::Network),
        ("Inactivity timeout (--ping-restart)", Cause::Network),
        ("RESOLVE: Cannot resolve host address", Cause::Network),
        ("Initialization Sequence Completed", Cause::Unknown),
    ] {
        let mut got = Cause::Unknown;
        got.observe(s);
        assert_eq!(got, c);
    }
    let mut got = Cause::Network;
    got.observe("AUTH_FAILED");
    got.observe("Connection reset");
    assert_eq!(got, Cause::Auth);
}

#[test]
fn sleep_disconnect_policy() {
    assert!(Cause::Unknown.retry(true));
    assert!(!Cause::Unknown.retry(false));
    assert!(Cause::Network.retry(false));
    for reason in [Cause::Config, Cause::Auth] {
        assert!(!reason.retry(true));
    }
}
