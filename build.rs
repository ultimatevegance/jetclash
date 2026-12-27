use std::{env, fs, path::PathBuf};

const ICON: &str = "packaging/JetClash.ico";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }

    println!("cargo::rerun-if-changed={ICON}");
    let ico = fs::read(ICON).expect("generate packaging/JetClash.ico with scripts/windows-icon.py");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("JetClash.res");
    fs::write(&output, icon_resources(&ico)).unwrap();
    println!("cargo::rustc-link-arg-bin=jetclash={}", output.display());
}

// MSVC accepts a .res directly. Emit only ordinal resources, so every
// RESOURCEHEADER is 32 bytes and we don't need rc.exe on the host's PATH.
fn resource(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
    out.extend(32_u32.to_le_bytes());
    for field in [0xffff, kind, 0xffff, id] {
        out.extend(field.to_le_bytes());
    }
    out.extend([0; 16]); // neutral language, zero flags and versions
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn icon_resources(ico: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    resource(&mut out, 0, 0, &[]); // mandatory null header
    assert_eq!(&ico[..6], &[0, 0, 1, 0, 7, 0]);
    let mut group = ico[..6].to_vec();
    let mut offset = 6 + 7 * 16;
    for (index, size) in [16, 24, 32, 48, 64, 128, 0].into_iter().enumerate() {
        let start = 6 + index * 16;
        let entry = &ico[start..start + 16];
        assert_eq!(&entry[..8], &[size, size, 0, 0, 1, 0, 32, 0]);
        let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        assert_eq!(
            u32::from_le_bytes(entry[12..].try_into().unwrap()) as usize,
            offset
        );
        let png = &ico[offset..offset + len];
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let id = index as u16 + 1;
        resource(&mut out, 3, id, png); // RT_ICON
        // GRPICONDIRENTRY replaces the ICO file offset with a resource ID.
        group.extend(&entry[..12]);
        group.extend(id.to_le_bytes());
        offset += len;
    }
    assert_eq!(offset, ico.len());
    // gpui_platform_windows::platform::load_icon requests ordinal 1.
    resource(&mut out, 14, 1, &group); // RT_GROUP_ICON
    out
}
