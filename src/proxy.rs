use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

#[cfg(not(test))]
extern "C" {
    fn rl_proxy_sync(entries: *const *const c_char) -> i32;
}

fn valid_suffix(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
        && d.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn proxy_domains(custom: &[String], pushed: &[String]) -> Result<Vec<String>> {
    ensure!(custom.len() <= 32, "最多填写 32 个代理例外域名");
    let mut entries = BTreeSet::new();
    if custom.is_empty() {
        entries.insert("*.300.cn".to_owned());
    }
    for d in custom {
        ensure!(
            valid_suffix(d.strip_prefix("*.").unwrap_or(d)),
            "无效的代理例外域名"
        );
        entries.insert(d.to_ascii_lowercase());
    }
    for d in pushed.iter().filter(|s| valid_suffix(s)) {
        entries.insert(d.to_ascii_lowercase());
    }
    Ok(entries.into_iter().collect())
}

fn bypass_rules(routes: &[PushedRoute], domains: &[String]) -> Result<BTreeSet<String>> {
    ensure!(domains.len() <= 48, "代理例外数量异常");
    let mut rules: BTreeSet<_> = routes.iter().map(ToString::to_string).collect();
    for d in domains {
        ensure!(
            valid_suffix(d.strip_prefix("*.").unwrap_or(d)),
            "无效的代理例外域名"
        );
        rules.insert(d.to_string());
        if !d.starts_with("*.") {
            rules.insert(format!("*.{d}"));
        }
    }
    Ok(rules)
}

#[derive(Default)]
struct ProxyState {
    lines: BTreeMap<String, BTreeSet<String>>,
    retry: bool,
}
static PROXY_STATE: Mutex<ProxyState> = Mutex::new(ProxyState {
    lines: BTreeMap::new(),
    retry: false,
});
impl ProxyState {
    fn union(&self) -> BTreeSet<&str> {
        self.lines
            .values()
            .flat_map(|rules| rules.iter().map(String::as_str))
            .collect()
    }
    // Unit tests exercise the real lease lifecycle without changing system preferences.
    #[cfg(test)]
    fn sync(&mut self) -> bool {
        true
    }
    #[cfg(not(test))]
    fn sync(&mut self) -> bool {
        let entries: Vec<_> = self
            .union()
            .into_iter()
            .map(|s| CString::new(s).unwrap())
            .collect();
        let ptrs: Vec<_> = entries
            .iter()
            .map(|s| s.as_ptr())
            .chain([std::ptr::null()])
            .collect();
        self.retry = unsafe { rl_proxy_sync(ptrs.as_ptr()) } == 0;
        !self.retry
    }
}

struct ProxyLease(String);
impl ProxyLease {
    fn acquire(rules: BTreeSet<String>) -> (Self, bool) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let key = SEQ
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_string();
        let mut state = PROXY_STATE.lock().unwrap();
        state.lines.insert(key.clone(), rules);
        (Self(key), state.sync())
    }
}
impl Drop for ProxyLease {
    fn drop(&mut self) {
        let mut state = PROXY_STATE.lock().unwrap();
        state.lines.remove(&self.0);
        state.sync();
    }
}

#[test]
fn proxy_scope_and_overlap() -> Result<()> {
    let domains = proxy_domains(
        &["Example.test".into()],
        &["example.test".into(), "local".into()],
    )?;
    assert_eq!(domains, ["example.test"]);
    for invalid in [
        "*",
        "*.com",
        "com",
        "all/0",
        "a..test",
        "x.test\n*",
        "1.2.3.4",
        "https://x.test",
    ] {
        assert!(bypass_rules(&[], &[invalid.into()]).is_err());
    }
    let mut state = ProxyState::default();
    state.lines.insert(
        "a".into(),
        bypass_rules(&[PushedRoute::cidr("10.90.0.0/16")?], &domains)?,
    );
    state.lines.insert(
        "b".into(),
        bypass_rules(&[PushedRoute::cidr("10.10.1.1")?], &domains)?,
    );
    assert_eq!(state.union().len(), 4);
    state.lines.remove("a");
    assert_eq!(
        state.union(),
        BTreeSet::from(["*.example.test", "example.test", "10.10.1.1"])
    );
    state.lines.remove("b");
    assert!(state.union().is_empty());
    Ok(())
}

#[test]
fn default_proxy_suffix_and_override() -> Result<()> {
    let defaults = proxy_domains(&[], &[])?;
    let active = proxy_domains(&defaults, &[])?;
    assert_eq!(
        bypass_rules(&[], &active)?,
        BTreeSet::from(["*.300.cn".into()])
    );
    let custom = proxy_domains(&["*.other.example".into()], &["corp.example".into()])?;
    assert_eq!(
        bypass_rules(&[], &custom)?,
        BTreeSet::from([
            "*.other.example".into(),
            "corp.example".into(),
            "*.corp.example".into()
        ])
    );
    assert!(proxy_domains(&["*.*.example".into()], &[]).is_err());
    Ok(())
}
