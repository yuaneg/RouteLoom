// Cache lives in the user process. The root helper never opens user paths.
use super::*;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
type Records = BTreeMap<String, u64>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn file(id: &str) -> Result<PathBuf> {
    ensure!(safe_id(id), "无效线路 ID");
    Ok(PathBuf::from(env::var("HOME")?)
        .join("Library/Application Support/RouteLoom/LearnedDomains")
        .join(format!("{id}.json")))
}

fn save(path: &std::path::Path, entries: &Records) -> Result<()> {
    let dir = path.parent().context("缓存目录无效")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| -> Result<()> {
        serde_json::to_writer(&mut f, entries)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn read(path: &std::path::Path) -> Result<Records> {
    let f = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Records::new()),
        Err(e) => return Err(e.into()),
    };
    ensure!(f.metadata()?.is_file(), "域名记录文件无效");
    Ok(serde_json::from_reader(BufReader::new(f))?)
}

pub fn load(id: &str) -> Vec<String> {
    let Ok(path) = file(id) else { return vec![] };
    let mut list: Vec<_> = read(&path)
        .unwrap_or_default()
        .into_iter()
        .filter(|(host, _)| valid_suffix(host))
        .collect();
    list.sort_by_key(|(_, seen)| std::cmp::Reverse(*seen));
    list.into_iter().map(|(host, _)| host).collect()
}

pub fn remember(id: &str, host: String) -> Result<()> {
    ensure!(valid_suffix(&host), "无效域名");
    let path = file(id)?;
    let t = now();
    let mut entries = read(&path)?;
    entries.insert(host, t);
    save(&path, &entries)
}

#[test]
fn private_per_line_cache() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = env::temp_dir().join(format!("rl-domains-{}-{}", std::process::id(), now()));
    let a = dir.join("A.json");
    assert!(file("../x").is_err());
    save(
        &a,
        &Records::from([
            ("test.example".into(), 100),
            ("*.test".into(), 99),
            ("old.example".into(), 1),
        ]),
    )?;
    assert_eq!(fs::metadata(&a)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(read(&a)?["old.example"], 1);
    assert!(read(&dir.join("B.json"))?.is_empty());
    let mut many = read(&a)?;
    for i in 0..3000 {
        many.insert(format!("host{i}.example"), i);
    }
    save(&a, &many)?;
    assert_eq!(read(&a)?, many);
    fs::write(&a, "broken")?;
    assert!(read(&a).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}
