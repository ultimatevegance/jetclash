// SPDX-License-Identifier: GPL-3.0-only
//! macOS AppKit helpers for styled status-bar speed titles and colored proxy
//! latency items in native `NSMenu`s.

use crate::{LatencyTone, TrayLatency};
use objc2::{AnyThread, rc::Retained, runtime::AnyObject};
use objc2_app_kit::{
    NSColor, NSFont, NSFontAttributeName, NSFontWeightMedium, NSForegroundColorAttributeName,
    NSMenu, NSMenuItem,
};
use objc2_foundation::{NSAttributedString, NSDictionary, NSMutableAttributedString, NSString};
use std::ffi::c_void;
use tray_icon::TrayIcon;

fn color_for_tone(tone: LatencyTone) -> Retained<NSColor> {
    match tone {
        LatencyTone::Fast => NSColor::systemGreenColor(),
        LatencyTone::Medium => NSColor::systemOrangeColor(),
        LatencyTone::Slow => NSColor::systemRedColor(),
        LatencyTone::Testing => NSColor::systemBlueColor(),
    }
}

fn attr_segment(
    text: &str,
    font: &NSFont,
    color: Option<&NSColor>,
) -> Retained<NSAttributedString> {
    let string = NSString::from_str(text);
    let font_obj: &AnyObject = font.as_ref();
    let attrs = match color {
        Some(color) => {
            let color_obj: &AnyObject = color.as_ref();
            NSDictionary::from_slices(
                &[unsafe { NSFontAttributeName }, unsafe {
                    NSForegroundColorAttributeName
                }],
                &[font_obj, color_obj],
            )
        }
        None => NSDictionary::from_slices(&[unsafe { NSFontAttributeName }], &[font_obj]),
    };
    unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &string,
            Some(&attrs),
        )
    }
}

/// Apply a color-coded latency prefix to a native macOS `NSMenuItem`, matching
/// the Proxies page thresholds (`Fast` green, `Medium` orange/amber, `Slow`
/// red, `Testing` blue) while leaving the proxy name uncolored so AppKit flips
/// it cleanly on highlight and light/dark appearance changes.
pub(super) fn style_proxy_item(item: &NSMenuItem, name: &str, latency: Option<&TrayLatency>) {
    let Some(latency) = latency else {
        item.setAttributedTitle(None);
        return;
    };
    let lat_font =
        NSFont::monospacedDigitSystemFontOfSize_weight(13.0, unsafe { NSFontWeightMedium });
    let menu_font = NSFont::menuFontOfSize(0.0);
    let lat_color = color_for_tone(latency.tone);
    let sep_color = NSColor::secondaryLabelColor();

    let combined = NSMutableAttributedString::new();
    combined.appendAttributedString(&attr_segment(&latency.text, &lat_font, Some(&lat_color)));
    combined.appendAttributedString(&attr_segment("  ·  ", &menu_font, Some(&sep_color)));
    combined.appendAttributedString(&attr_segment(name, &menu_font, None));
    item.setAttributedTitle(Some(&combined));
}

/// Grab the most recently appended `NSMenuItem` from a muda `Menu` or `Submenu`
/// `ns_menu()` pointer.
pub(super) fn last_menu_item(ns_menu_ptr: *mut c_void) -> Option<Retained<NSMenuItem>> {
    if ns_menu_ptr.is_null() {
        return None;
    }
    let menu = unsafe { &*(ns_menu_ptr as *const NSMenu) };
    let count = menu.numberOfItems();
    if count <= 0 {
        return None;
    }
    menu.itemAtIndex(count - 1)
}

/// Normalize speed string into a clean inline single-line menu bar label
/// (e.g. `" ↓1.85 MB/s  ↑12.4 KB/s"`).
pub(super) fn format_inline_speed(speed: &str) -> String {
    let trimmed = speed.trim();
    if let (Some(down_start), Some(up_start)) = (trimmed.find('↓'), trimmed.find('↑')) {
        let down = trimmed[down_start + '↓'.len_utf8()..up_start].trim();
        let up = trimmed[up_start + '↑'.len_utf8()..].trim();
        if !down.is_empty() && !up.is_empty() {
            return format!(" ↓{down}  ↑{up}");
        }
    }
    format!(" {trimmed}")
}

/// Render live network speed inline in the macOS menu bar using monospaced
/// digits so the status item width stays steady as rates update.
pub(super) fn set_speed_title(icon: &TrayIcon, speed: &str) {
    if speed.trim().is_empty() {
        icon.set_title(None::<&str>);
        return;
    }
    let text = format_inline_speed(speed);
    let font = NSFont::monospacedDigitSystemFontOfSize_weight(12.0, unsafe { NSFontWeightMedium });
    let string = NSString::from_str(&text);
    let font_obj: &AnyObject = font.as_ref();
    let attrs = NSDictionary::from_slices(&[unsafe { NSFontAttributeName }], &[font_obj]);
    let attributed = unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &string,
            Some(&attrs),
        )
    };
    icon.set_attributed_title(Some(&attributed));
}

#[cfg(test)]
mod tests {
    use super::format_inline_speed;

    #[test]
    fn inline_speed_formats_download_and_upload_on_one_line() {
        assert_eq!(
            format_inline_speed(" ↓1.85 MB/s ↑12.4 KB/s"),
            " ↓1.85 MB/s  ↑12.4 KB/s"
        );
        assert_eq!(format_inline_speed(" ↓0 B/s ↑0 B/s"), " ↓0 B/s  ↑0 B/s");
        assert_eq!(format_inline_speed(" 42 KB/s"), " 42 KB/s");
    }
}
