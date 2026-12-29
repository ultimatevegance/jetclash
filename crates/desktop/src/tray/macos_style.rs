// SPDX-License-Identifier: GPL-3.0-only
//! AppKit presentation for native menu items. The menu library still owns
//! keyboard navigation, selection state and all action IDs.

use super::{Row, display_name, latency, layout};
use crate::{Action, LatencyTone, State, TrayLatency};
use layout::{Branch, Note, language};
use objc2::{AnyThread, rc::Retained, runtime::AnyObject};
use objc2_app_kit::{
    NSColor, NSFont, NSFontAttributeName, NSFontWeightMedium, NSForegroundColorAttributeName,
    NSMenu, NSMenuItem,
};
use objc2_foundation::{NSAttributedString, NSDictionary, NSMutableAttributedString, NSString};
use std::ffi::c_void;
use tray_icon::TrayIcon;

type Object = *const c_void;

// All arguments are borrowed for the duration of a main-thread call.
// AppKit retains the attributed title; only the clock copies a string.
unsafe extern "C" {
    fn jc_menu_watch(menu: Object);
    fn jc_menu_watch_group(root: Object, menu: Object, identifier: usize);
    fn jc_menu_tracking(root: Object) -> bool;
    fn jc_menu_take_preview(root: Object) -> usize;
    fn jc_menu_header(item: Object, status: Object, running: bool, warning: bool, elapsed: f64);
    fn jc_menu_pair(item: Object, name: Object, value: Object, heading: bool);
    fn jc_menu_group(item: Object, name: Object, selection: Object, reading: Object);
    fn jc_menu_node(item: Object, name: Object, reading: Object, tone: i32);
    fn jc_menu_switch(item: Object, name: Object, status: Object, checked: bool);
    fn jc_menu_test(item: Object, name: Object);
    fn jc_menu_note(item: Object, text: Object, footer: bool);
}

/// Keep native objects beside the routes of the menu they belong to. A queued
/// rebuild must not receive previews or replace a menu during AppKit tracking.
#[derive(Default)]
pub(super) struct Tracking {
    root: Option<Retained<NSMenu>>,
    groups: Vec<(String, Retained<NSMenuItem>)>,
}

impl Tracking {
    pub(super) fn attach(&mut self, root: *mut c_void) {
        // SAFETY: the caller owns the main-thread muda Menu containing this
        // NSMenu. Retaining it keeps the observer alive until we swap routes.
        self.root = unsafe { Retained::retain(root.cast::<NSMenu>()) };
        if let Some(menu) = self.root.as_deref() {
            // SAFETY: the AppKit menu is live and confined to the main thread.
            unsafe { jc_menu_watch(native(menu)) }
        }
    }

    pub(super) fn group(&mut self, item: Retained<NSMenuItem>, children: &[Row]) {
        let Some(name) = layout::group_name(children) else {
            return;
        };
        if matches!(
            children.first(),
            Some(Row::Item(_, Action::TestGroup(..), ..))
        ) && let (Some(root), Some(menu)) = (self.root.as_deref(), item.submenu())
        {
            // SAFETY: both menus are retained during installation. Only an
            // opaque one-based index crosses the FFI boundary, never a Rust ref.
            unsafe { jc_menu_watch_group(native(root), native(&*menu), self.groups.len() + 1) }
        }
        self.groups.push((name.to_owned(), item));
    }

    pub(super) fn active(&self) -> bool {
        // SAFETY: root retains the menu holding this observer.
        self.root
            .as_deref()
            .is_some_and(|root| unsafe { jc_menu_tracking(native(root)) })
    }

    pub(super) fn preview(&self, state: &State) -> Option<Action> {
        if state.test_busy {
            return None;
        }
        let root = self.root.as_deref()?;
        // SAFETY: only the observer for this retained menu supplies indices.
        let id = unsafe { jc_menu_take_preview(native(root)) };
        let (group, _) = self.groups.get(id.checked_sub(1)?)?;
        Some(Action::PreviewGroup(group.clone(), state.test_generation))
    }

    pub(super) fn refresh(&self, old: &State, state: &State) {
        for (group, item) in &self.groups {
            let before = layout::group_branch(old, group);
            let after = layout::group_branch(state, group);
            if before == after {
                continue;
            }
            style_heading(item, after);
            if let Some(menu) = item.submenu()
                && menu.numberOfItems() > 0
                && let Some(note) = menu.itemAtIndex(0)
            {
                layout::group_path(state, group).apply(&note);
            }
        }
    }
}

fn native<T>(obj: &T) -> Object {
    std::ptr::from_ref(obj).cast()
}

fn string(text: &str) -> Retained<NSString> {
    NSString::from_str(text)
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

fn style_update_item(item: &NSMenuItem, name: &str) {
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

impl Note {
    pub(super) fn apply(&self, item: &NSMenuItem) {
        match self {
            Self::Section(title, value) => unsafe {
                jc_menu_pair(
                    native(item),
                    native(&*string(title)),
                    native(&*string(value)),
                    true,
                )
            },
            Self::Path(path) => unsafe {
                jc_menu_note(native(item), native(&*string(path)), false)
            },
            Self::Footer(text) => unsafe {
                jc_menu_note(native(item), native(&*string(text)), true)
            },
        }
    }
}

pub(super) fn style_command(item: &NSMenuItem, state: &State, action: &Action, text: &str) {
    let lang = language(state);
    match action {
        Action::Show if layout::is_header(state, action, text) => {
            let status = layout::core_status(state);
            unsafe {
                jc_menu_header(
                    native(item),
                    native(&*string(status)),
                    state.running,
                    state.core_warning.is_some(),
                    layout::elapsed(state).map_or(-1.0, |d| d.as_secs_f64()),
                )
            }
        }
        Action::TestGroup(..) => unsafe { jc_menu_test(native(item), native(&*string(text))) },
        Action::CheckUpdates if state.update_available => {
            style_update_item(item, lang.tr("Check for Updates"));
        }
        _ => (),
    }
}

pub(super) fn style_branch(item: &NSMenuItem, state: &State, children: &[Row]) {
    if let Some(branch) = layout::branch(state, children) {
        style_heading(item, branch);
    }
}

fn style_heading(item: &NSMenuItem, branch: Branch<'_>) {
    match branch {
        Branch::Group {
            name,
            path,
            reading,
        } => unsafe {
            jc_menu_group(
                native(item),
                native(&*string(&name)),
                native(&*string(&path)),
                native(&*string(reading)),
            );
        },
        Branch::Pair(title, value) => unsafe {
            jc_menu_pair(
                native(item),
                native(&*string(title)),
                native(&*string(value)),
                false,
            )
        },
    }
}

pub(super) fn style_node(
    item: &NSMenuItem,
    state: &State,
    name: &str,
    reading: Option<&TrayLatency>,
) {
    let (text, tone) = match reading {
        Some(latency) => (
            latency.text.as_str(),
            match latency.tone {
                LatencyTone::Fast => 1,
                LatencyTone::Medium => 2,
                LatencyTone::Slow => 3,
                LatencyTone::Testing => 4,
            },
        ),
        None => (layout::untested(state), 0),
    };
    unsafe {
        jc_menu_node(
            native(item),
            native(&*string(&display_name(name, 96))),
            native(&*string(text)),
            tone,
        );
    }
}

/// Retain only items whose presentation can be refreshed in place.
pub(super) fn style_check(item: &NSMenuItem, state: &State, action: &Action, value: bool) -> bool {
    let key = match action {
        Action::Select(group, name) => {
            style_node(item, state, name, latency(state, group, name));
            return true;
        }
        Action::ToggleSystem => "System proxy",
        Action::ToggleTun => "TUN mode",
        Action::ToggleTraySpeed => jetclash_i18n::msgid!("tray", "Show speed in menu bar"),
        _ => return false,
    };
    unsafe {
        jc_menu_switch(
            native(item),
            native(&*string(language(state).tr(key))),
            native(&*string(language(state).tr(if value {
                "On"
            } else {
                "Off"
            }))),
            value,
        );
    }
    true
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
