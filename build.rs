fn main() {
    let source = "src/runtime/mihomo/dns/macos.c";
    println!("cargo:rerun-if-changed={source}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // Use the SDK's libproc structures, including the platform socket unions.
        cc::Build::new().file(source).compile("jetclash_dns");
    }
}
