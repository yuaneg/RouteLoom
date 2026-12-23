fn main() {
    println!("cargo:rerun-if-changed=src/proxy_store.c");
    cc::Build::new().file("src/proxy_store.c").compile("proxy_store");
    println!("cargo:rerun-if-changed=src/dns_store.c");
    cc::Build::new().file("src/dns_store.c").compile("dns_store");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
