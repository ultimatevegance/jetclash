// SPDX-License-Identifier: GPL-3.0-only
//! AppKit presentation for native menu items. The menu library still owns
//! keyboard navigation, selection state and all action IDs.

use super::{Row, Status, display_name, latency, layout, status::Routing};
use crate::{Action, LatencyTone, State, TrayLatency};
use layout::{Branch, caption, captions, language, summary};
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
    fn jc_menu_header(item: Object, name: Object, status: Object, detail: Object, elapsed: f64);
    fn jc_menu_bar_caption(line: Object, name: Object, labels: Object);
    fn jc_menu_bar_adapt(item: Object);
    fn jc_menu_pair(item: Object, name: Object, value: Object);
    fn jc_menu_group(item: Object, name: Object, selection: Object, reading: Object);
    fn jc_menu_node(item: Object, name: Object, reading: Object, tone: i32);
    fn jc_menu_reserve_node(menu: Object, name: Object);
    fn jc_menu_test(item: Object, name: Object);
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
        if let Some(menu) = item.submenu() {
            // Measure the names once, before appending any rows. Readings
            // can then refresh without resizing the menu under the pointer.
            for row in children {
                if let Row::Item(_, Action::Select(_, name), ..) = row {
                    let name = string(&display_name(name, 96));
                    // SAFETY: the attached NSMenu and NSString outlive the call.
                    unsafe { jc_menu_reserve_node(native(&*menu), native(&*name)) }
                }
            }
        }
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
        }
    }
}

fn native<T>(obj: &T) -> Object {
    std::ptr::from_ref(obj).cast()
}

pub(super) fn adapt_status_icon(icon: &TrayIcon) {
    if let Some(item) = icon.ns_status_item() {
        // The status item lives on the main thread. AppKit owns the new
        // image and resolves its foreground again for each menu bar.
        unsafe { jc_menu_bar_adapt(native(&*item)) };
    }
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

pub(super) fn style_command(item: &NSMenuItem, state: &State, action: &Action, text: &str) {
    let lang = language(state);
    match action {
        Action::Show if layout::is_header(state, action, text) => style_header(item, state),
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

/// Native checkmarks and highlights belong to AppKit. Only proxy nodes
/// need an attributed title for their right-aligned latency.
pub(super) fn style_check(item: &NSMenuItem, state: &State, action: &Action) -> bool {
    if let Action::Select(group, name) = action {
        style_node(item, state, name, latency(state, group, name));
        return true;
    }
    false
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

fn detail(state: &State) -> String {
    let mut text = summary(state);
    if state.running
        && !matches!(
            Status::from(state).routing,
            Routing::Warning | Routing::Local
        )
    {
        text.push('\n');
        text.push_str(layout::core_status(state));
    }
    text
}

pub(super) fn style_header(item: &NSMenuItem, state: &State) {
    let name = language(state).tr("Show JetClash");
    let elapsed = layout::elapsed(state).map_or(-1.0, |d| d.as_secs_f64());
    // All strings are borrowed. Tracking copies the tooltip for its clock.
    unsafe {
        jc_menu_header(
            native(item),
            native(&*string(name)),
            native(&*string(&summary(state))),
            native(&*string(&detail(state))),
            elapsed,
        );
    }
}

/// Each complete rate fits in nine characters. Keep the arrow next to
/// its value even at zero and reserve a fixed slot for each direction.
pub(super) fn format_inline_speed(speed: &str) -> String {
    let trimmed = speed.trim();
    if trimmed.is_empty() {
        return format!(" ↓{:<9}  ↑{:<9}", "—", "—");
    }
    if let Some((down, up)) = trimmed.strip_prefix('↓').and_then(|s| s.split_once('↑'))
        && let Some((rx, rx_unit)) = down.trim().split_once(' ')
        && let Some((tx, tx_unit)) = up.trim().split_once(' ')
    {
        let down = format!("{rx} {rx_unit}");
        let up = format!("{tx} {tx_unit}");
        return format!(" ↓{down:<9}  ↑{up:<9}");
    }
    format!(" {trimmed}")
}

// Digit-only monospacing still lets punctuation, spaces and the unit shift
// the status item. Apply the same fixed-pitch font to the complete label.
fn speed_title(speed: &str) -> Retained<NSAttributedString> {
    let font = NSFont::monospacedSystemFontOfSize_weight(11.0, unsafe { NSFontWeightMedium });
    attr_segment(&format_inline_speed(speed), &font, None)
}

/// The caption is measured only when language or status changes. Rate
/// ticks append to a copy and leave both menu routes and tooltip untouched.
#[derive(Default)]
pub(super) struct Bar {
    label: Option<Retained<NSMutableAttributedString>>,
    show_speed: bool,
}

impl Bar {
    fn new(state: &State) -> Self {
        let label = state.tray_mode_label.then(|| {
            let line = NSMutableAttributedString::new();
            let name = string(caption(state));
            let labels = string(&captions(state).join("\n"));
            // The helper appends to our new mutable string and retains no arguments.
            unsafe { jc_menu_bar_caption(native(&*line), native(&*name), native(&*labels)) };
            line
        });
        Self {
            label,
            show_speed: state.tray_speed,
        }
    }

    fn title(&self, speed: &str) -> Retained<NSMutableAttributedString> {
        let title = NSMutableAttributedString::new();
        if let Some(label) = &self.label {
            title.appendAttributedString(label);
        }
        if self.show_speed {
            title.appendAttributedString(&speed_title(speed));
        }
        title
    }

    pub(super) fn publish(&self, icon: &TrayIcon, speed: &str) {
        if !self.show_speed && self.label.is_none() {
            icon.set_title(None::<&str>);
        } else {
            icon.set_attributed_title(Some(&self.title(speed)));
        }
    }

    pub(super) fn update(&mut self, icon: &TrayIcon, state: &State) -> anyhow::Result<()> {
        let mut tooltip = format!("JetClash · {}", detail(state));
        if state.tray_speed && state.running {
            let lang = language(state);
            tooltip.push_str(&format!(
                "\n↓ {}   ↑ {}",
                lang.tr("Download speed"),
                lang.tr("Upload speed")
            ));
        }
        icon.set_tooltip(Some(tooltip))?;
        *self = Self::new(state);
        self.publish(icon, &state.speed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Bar, State, caption, captions, detail, format_inline_speed, summary};

    #[test]
    fn captions_and_rates_have_stable_native_widths_in_every_language() {
        use objc2_app_kit::NSAttributedStringNSStringDrawing;
        for lang in jetclash_i18n::LANGUAGES {
            for tray_speed in [false, true] {
                let mut state = State {
                    tray_speed,
                    tray_mode_label: true,
                    language: lang.tag.into(),
                    ..State::default()
                };
                let width = Bar::new(&state).title("").size().width;
                assert!(width > 0.);
                for (i, mode) in ["rule", "GLOBAL", "direct", "off", "warning"]
                    .into_iter()
                    .enumerate()
                {
                    state.mode = mode.into();
                    state.running = i < 3;
                    state.switch_failed = i == 4;
                    assert_eq!(caption(&state), captions(&state)[i]);
                    let bar = Bar::new(&state);
                    for speed in ["", " ↓0 B/s ↑0 B/s", " ↓1024 GB/s ↑1.85 MB/s"] {
                        let title = bar.title(speed);
                        let text = title.string().to_string();
                        assert!(text.contains(caption(&state)));
                        assert_eq!(text.contains('↓') && text.contains('↑'), tray_speed);
                        assert!(
                            (title.size().width - width).abs() < 0.01,
                            "{} {text:?} {} vs {width}",
                            lang.tag,
                            title.size().width
                        );
                    }
                }
            }
        }
        let compact = Bar::new(&State::default());
        assert_eq!(compact.title(" ↓0 B/s ↑0 B/s").length(), 0);
    }

    #[test]
    fn route_is_explicit_and_unconfirmed_states_take_priority() {
        let mut state = State {
            running: true,
            mode: "direct".into(),
            ..State::default()
        };
        assert_eq!(summary(&state), "Direct · Core only");
        state.system = true;
        assert_eq!(summary(&state), "Direct · System proxy");
        state.tun = true;
        assert_eq!(detail(&state), "Direct · System proxy + TUN\nCore running");
        state.system = false;
        assert_eq!(summary(&state), "Direct · TUN");
        state.running = false;
        assert_eq!(summary(&state), "Core stopped");
        state.tun_unknown = true;
        assert_eq!(caption(&state), "Alert");
        assert_eq!(detail(&state), "Retry TUN cleanup");
        state.core_warning = Some("Proxy recovery needed");
        assert_eq!(detail(&state), "Proxy recovery needed");
    }

    #[test]
    fn inline_speed_formats_download_and_upload_on_one_line() {
        assert_eq!(
            format_inline_speed(" ↓1.85 MB/s ↑12.4 KB/s"),
            " ↓1.85 MB/s  ↑12.4 KB/s"
        );
        assert_eq!(
            format_inline_speed(" ↓0 B/s ↑0 B/s"),
            " ↓0 B/s      ↑0 B/s    "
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
