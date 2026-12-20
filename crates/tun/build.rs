fn main() {
    println!("cargo:rerun-if-changed=native/macos");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    cc::Build::new()
        .file("native/macos/client.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("jetclash_tun_client");
    cc::Build::new()
        .file("native/macos/daemon.m")
        .file("native/macos/network.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("jetclash_service");
    cc::Build::new()
        .file("native/macos/sockets.c")
        .compile("jetclash_dns");
    for framework in [
        "Foundation",
        "Security",
        "ServiceManagement",
        "SystemConfiguration",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    println!("cargo:rustc-link-lib=objc");
}
