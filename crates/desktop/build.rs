// SPDX-License-Identifier: GPL-3.0-only
fn main() {
    println!("cargo:rerun-if-changed=native/macos/menu.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let mut build = cc::Build::new();
    if std::env::var_os("MACOSX_DEPLOYMENT_TARGET").is_none() {
        match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("aarch64") => {
                build.flag("-mmacosx-version-min=11.0");
            }
            Ok("x86_64") => {
                build.flag("-mmacosx-version-min=10.15");
            }
            _ => {}
        }
    }
    build
        .file("native/macos/menu.m")
        .flag("-fobjc-arc")
        .flag("-fblocks")
        .compile("jetclash_menu");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=objc");
}
