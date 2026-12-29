fn setting(key: &str) -> String {
    let output = std::process::Command::new("python3")
        .args(["../packaging/app_name.py", key])
        .output()
        .expect("python3");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

fn main() {
    println!("cargo:rerun-if-changed=../config.json");
    println!("cargo:rerun-if-changed=../packaging/app_name.py");
    let id = setting("bundleId");
    println!("cargo:rustc-env=RL_ID={id}");
    println!("cargo:rustc-env=RL_HELPER={}", setting("helperName"));
    println!("cargo:rustc-env=RL_FOLDER={}", setting("dataFolder"));
    let define = format!("\"{id}\"");
    // Intel binaries need an explicit ad-hoc signature for the helper's
    // code identity checks, including when running cargo test.
    if std::env::var("TARGET").as_deref() == Ok("x86_64-apple-darwin") {
        println!("cargo:rustc-link-arg=-Wl,-adhoc_codesign");
    }
    println!("cargo:rerun-if-changed=src/proxy_store.c");
    cc::Build::new()
        .define("RL_ID", define.as_str())
        .file("src/proxy_store.c")
        .compile("proxy_store");
    println!("cargo:rerun-if-changed=src/dns_store.c");
    cc::Build::new()
        .define("RL_ID", define.as_str())
        .file("src/dns_store.c")
        .compile("dns_store");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
