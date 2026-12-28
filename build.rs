fn main() {
    // Intel binaries need an explicit ad-hoc signature for the helper's
    // code identity checks, including when running cargo test.
    if std::env::var("TARGET").as_deref() == Ok("x86_64-apple-darwin") {
        println!("cargo:rustc-link-arg=-Wl,-adhoc_codesign");
    }
    println!("cargo:rerun-if-changed=src/proxy_store.c");
    cc::Build::new().file("src/proxy_store.c").compile("proxy_store");
    println!("cargo:rerun-if-changed=src/dns_store.c");
    cc::Build::new().file("src/dns_store.c").compile("dns_store");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
