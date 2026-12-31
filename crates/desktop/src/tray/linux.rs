// SPDX-License-Identifier: GPL-3.0-only
//! StatusNotifierItem runs on ksni's own executor. D-Bus callbacks only queue actions.
use super::{
    Action, Artwork, Result, Row, State, click, dbus_menu, layout, opens_menu, pixels, same_layout,
    same_values,
};
use ksni::{
    Icon, MenuItem,
    blocking::{Handle, TrayMethods},
    menu::{CheckmarkItem, StandardItem, SubMenu},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, Sender},
};

fn icon(mut data: Vec<u8>) -> Icon {
    for pixel in data.as_chunks_mut::<4>().0 {
        pixel.rotate_right(1); // RGBA to network-order ARGB
    }
    Icon {
        width: 48,
        height: 48,
        data,
    }
}

#[derive(Clone)]
struct Model {
    state: Arc<State>,
    rows: Arc<[Row]>,
    speed: String,
    seconds: Option<u64>,
    icon: Icon,
    actions: Sender<Action>,
    online: Arc<AtomicBool>,
}

impl Model {
    fn tick(&mut self) -> bool {
        let seconds = layout::elapsed(&self.state).map(|d| d.as_secs());
        let changed = self.seconds != seconds;
        self.seconds = seconds;
        changed
    }
}

struct Item<const MENU: bool>(Model);

impl<const MENU: bool> ksni::Tray for Item<MENU> {
    const MENU_ON_ACTIVATE: bool = MENU;

    fn id(&self) -> String {
        "jetclash".into()
    }
    fn title(&self) -> String {
        "JetClash".into()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: self.title(),
            description: layout::plain::tooltip(&self.0.state, &self.0.speed),
            ..Default::default()
        }
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        vec![self.0.icon.clone()]
    }
    fn activate(&mut self, _: i32, _: i32) {
        if let Some(action) = click(&self.0.state.tray_event) {
            let _ = self.0.actions.send(action);
        }
    }
    // Override ksni's opt-out so opening the root rereads the clock on demand.
    fn menu_about_to_show(&mut self) {
        self.0.tick();
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        convert(&self.0.rows, &self.0)
    }
    fn watcher_online(&self) {
        self.0.online.store(true, Ordering::Release);
    }
    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        self.0.online.store(false, Ordering::Release);
        true // Re-register when the desktop shell restarts.
    }
}

fn convert<const MENU: bool>(rows: &[Row], model: &Model) -> Vec<MenuItem<Item<MENU>>> {
    rows.iter()
        .map(|row| match row {
            Row::Separator => MenuItem::Separator,
            Row::Note(note) => StandardItem {
                label: note.label(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            Row::Branch(text, enabled, children) => SubMenu {
                label: text.clone(),
                enabled: *enabled,
                submenu: convert(children, model),
                ..Default::default()
            }
            .into(),
            Row::Item(text, action, checked, enabled) => {
                let title = if layout::is_header(&model.state, action, text) {
                    layout::plain::header(&model.state, model.seconds)
                } else {
                    text.clone()
                };
                let action = action.clone();
                let enabled = *enabled;
                let activate = Box::new(move |item: &mut Item<MENU>| {
                    if enabled {
                        let _ = item.0.actions.send(action.clone());
                    }
                });
                match checked {
                    Some(checked) => CheckmarkItem {
                        label: title,
                        enabled,
                        checked: *checked,
                        activate,
                        ..Default::default()
                    }
                    .into(),
                    None => StandardItem {
                        label: title,
                        enabled,
                        activate,
                        ..Default::default()
                    }
                    .into(),
                }
            }
        })
        .collect()
}

// Each registration has a unique D-Bus name, a fixed activation mode and
// a stable mapping of menu IDs to actions.
enum Service {
    Menu(Handle<Item<true>>),
    Action(Handle<Item<false>>),
}

impl Service {
    fn start(model: &mut Model) -> Option<Self> {
        model.online = Arc::new(AtomicBool::new(true));
        model.tick();
        if opens_menu(&model.state.tray_event) {
            Item::<true>(model.clone())
                .assume_sni_available(true)
                .spawn()
                .ok()
                .map(Self::Menu)
        } else {
            Item::<false>(model.clone())
                .assume_sni_available(true)
                .spawn()
                .ok()
                .map(Self::Action)
        }
    }

    fn refresh(&self, model: &mut Model) {
        model.tick();
        match self {
            Self::Menu(h) => h.update(|i| i.0 = model.clone()),
            Self::Action(h) => h.update(|i| i.0 = model.clone()),
        };
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        match self {
            Self::Menu(h) => h.shutdown(),
            Self::Action(h) => h.shutdown(),
        };
    }
}

pub(crate) struct Tray {
    artwork: Artwork,
    service: Option<Service>,
    model: Model,
    actions: Receiver<Action>,
}

impl Tray {
    pub(crate) fn new(state: State, png: Option<&[u8]>) -> Result<Self> {
        let (tx, actions) = mpsc::channel();
        let artwork = Artwork::new(&state, png, 48)?;
        let mut model = Model {
            speed: state.speed.trim().into(),
            seconds: None,
            rows: dbus_menu::snapshot(&state),
            state: Arc::new(state),
            icon: icon(artwork.render(48)),
            actions: tx,
            online: Arc::default(),
        };
        // Missing session bus is normal in headless sessions; keep hotkeys usable.
        let service = Service::start(&mut model);
        Ok(Self {
            artwork,
            service,
            model,
            actions,
        })
    }

    pub(crate) fn available(&self) -> bool {
        self.model.online.load(Ordering::Acquire)
            && match &self.service {
                Some(Service::Menu(h)) => !h.is_closed(),
                Some(Service::Action(h)) => !h.is_closed(),
                None => false,
            }
    }

    pub(crate) fn update_speed(&mut self, speed: &str) -> Result<()> {
        if let Some(service) = &self.service
            && self.model.speed != speed.trim()
        {
            speed.trim().clone_into(&mut self.model.speed);
            service.refresh(&mut self.model);
        }
        Ok(())
    }

    pub(crate) fn update(&mut self, state: &State) -> Result<()> {
        let Some(service) = &self.service else {
            return Ok(());
        };
        // Coalesce tooltip, icon and menu changes into a single ksni update.
        let changed = self.artwork.update(state, 48, |rgba, _| {
            self.model.icon = icon(rgba);
            Ok(())
        })?;
        let speed_changed = self.model.speed != state.speed.trim();
        if speed_changed {
            state.speed.trim().clone_into(&mut self.model.speed);
        }
        let old = &self.model.state;
        if !same_layout(old, state) || !same_values(old, state) {
            let menu = opens_menu(&state.tray_event);
            let rows = dbus_menu::snapshot(state);
            let reuse = menu == matches!(service, Service::Menu(_))
                && dbus_menu::routes_match(&self.model.rows, &rows);
            self.model.rows = rows;
            self.model.state = Arc::new(state.clone());
            if reuse {
                service.refresh(&mut self.model);
            } else {
                // Discard queued messages and any late callbacks from the
                // retiring connection, including actions on removed nodes.
                (self.model.actions, self.actions) = mpsc::channel();
                self.service = Service::start(&mut self.model);
            }
        } else if changed || speed_changed {
            service.refresh(&mut self.model);
        }
        Ok(())
    }

    pub(crate) fn set_icon(&mut self, png: &[u8], _: bool) -> Result<()> {
        self.model.icon = icon(pixels(png, 48)?);
        if let Some(service) = &self.service {
            service.refresh(&mut self.model);
        }
        Ok(())
    }

    pub(crate) fn poll(&mut self, actions: &mut Vec<Action>) {
        actions.extend(self.actions.try_iter());
        // Uptime is independent of whether the user shows transfer rates.
        if let Some(service) = &self.service
            && self.model.online.load(Ordering::Acquire)
            && self.model.tick()
        {
            service.refresh(&mut self.model);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray as _;

    #[test]
    fn callbacks_only_enqueue_actions() {
        let (actions, rx) = mpsc::channel();
        let state = Arc::new(State {
            tray_event: "tun_mode".into(),
            tray_menu: vec!["system_proxy".into()],
            ..State::default()
        });
        let mut item = Item::<false>(Model {
            speed: "↓1 KB/s".into(),
            seconds: None,
            rows: dbus_menu::snapshot(&state),
            state,
            icon: Icon {
                width: 1,
                height: 1,
                data: vec![255; 4],
            },
            actions,
            online: Arc::default(),
        });
        assert_eq!(item.tool_tip().title, "JetClash");
        assert_eq!(item.tool_tip().description, "Core stopped");
        let state = Arc::make_mut(&mut item.0.state);
        state.running = true;
        state.tray_speed = true;
        state.system = true;
        state.mode = "direct".into();
        assert_eq!(
            item.tool_tip().description,
            "Direct · System proxy\n↓1 KB/s"
        );
        item.activate(0, 0);
        Arc::make_mut(&mut item.0.state).tray_event = "disabled".into();
        item.activate(0, 0);
        let MenuItem::Checkmark(toggle) = item.menu().remove(0) else {
            panic!()
        };
        (toggle.activate)(&mut item);
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [Action::ToggleTun, Action::ToggleSystem]
        );
        assert!(item.watcher_offline(ksni::OfflineReason::No));
        assert!(!item.0.online.load(Ordering::Acquire));
        item.watcher_online();
        assert!(item.0.online.load(Ordering::Acquire));
    }
}
