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

pub(super) fn style_update_item(item: &NSMenuItem, name: &str) {
    let combined = NSMutableAttributedString::new();
    let font = NSFont::menuFontOfSize(0.);
    combined.appendAttributedString(&attr_segment(name, &font, None));
    combined.appendAttributedString(&attr_segment(
        "  NEW",
        &font,
        Some(&NSColor::systemRedColor()),
    ));
    item.setAttributedTitle(Some(&combined));
}

/// Apply a color-coded latency suffix to a native macOS `NSMenuItem`, matching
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
    combined.appendAttributedString(&attr_segment(name, &menu_font, None));
    combined.appendAttributedString(&attr_segment("  ·  ", &menu_font, Some(&sep_color)));
    combined.appendAttributedString(&attr_segment(&latency.text, &lat_font, Some(&lat_color)));
    item.setAttributedTitle(Some(&combined));
}

/// Grab the last item of the live root menu or an attached submenu.
/// The caller keeps the menu alive for this call. Null skips native styling.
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

/// `traffic` emits at most four characters per number, including a decimal
/// point or a rounded 1024. Reserve a second column for the unit (B/s..EB/s).
pub(super) fn format_inline_speed(speed: &str) -> String {
    let trimmed = speed.trim();
    if let Some((down, up)) = trimmed.strip_prefix('↓').and_then(|s| s.split_once('↑'))
        && let Some((rx, rx_unit)) = down.trim().split_once(' ')
        && let Some((tx, tx_unit)) = up.trim().split_once(' ')
    {
        return format!(" ↓{rx:>4} {rx_unit:>4}  ↑{tx:>4} {tx_unit:>4}");
    }
    format!(" {trimmed}")
}

// Digit-only monospacing still lets punctuation, spaces and the unit shift
// the status item. Apply the same fixed-pitch font to the complete label.
fn speed_title(speed: &str) -> Retained<NSAttributedString> {
    let font = NSFont::monospacedSystemFontOfSize_weight(12.0, unsafe { NSFontWeightMedium });
    attr_segment(&format_inline_speed(speed), &font, None)
}

pub(super) fn set_speed_title(icon: &TrayIcon, speed: &str) {
    if speed.trim().is_empty() {
        icon.set_title(None::<&str>);
        return;
    }
    icon.set_attributed_title(Some(&speed_title(speed)));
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
        assert_eq!(
            format_inline_speed(" ↓0 B/s ↑0 B/s"),
            " ↓   0  B/s  ↑   0  B/s"
        );
        assert_eq!(format_inline_speed(" 42 KB/s"), " 42 KB/s");
        assert_eq!(format_inline_speed("↑5 B/s ↓"), " ↑5 B/s ↓");
    }

    #[test]
    fn both_rate_columns_keep_their_width_across_digits_and_units() {
        use objc2_app_kit::NSAttributedStringNSStringDrawing;
        let rates = [
            "0 B/s",
            "1.00 B/s",
            "9.99 KB/s",
            "67.0 KB/s",
            "433 MB/s",
            "1024 GB/s",
            "16.0 EB/s",
        ];
        let width = super::speed_title(" ↓0 B/s ↑0 B/s").size().width;
        assert!(width > 0.);
        for down in rates {
            for up in rates {
                let input = format!(" ↓{down} ↑{up}");
                let label = format_inline_speed(&input);
                assert_eq!(label.chars().count(), 23, "{label}");
                assert_eq!(label.chars().position(|c| c == '↑'), Some(13));
                assert_eq!(super::speed_title(&input).size().width, width, "{label}");
            }
        }
    }
}
