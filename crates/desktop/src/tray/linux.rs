// SPDX-License-Identifier: GPL-3.0-only
//! StatusNotifierItem runs on ksni's own executor. D-Bus callbacks only queue actions.
use super::{
    Action, Artwork, Result, Row, State, click, label, opens_menu, pixels, rows, same_layout,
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
    icon: Icon,
    actions: Sender<Action>,
    online: Arc<AtomicBool>,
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
    fn icon_pixmap(&self) -> Vec<Icon> {
        vec![self.0.icon.clone()]
    }
    fn activate(&mut self, _: i32, _: i32) {
        if let Some(action) = click(&self.0.state.tray_event) {
            let _ = self.0.actions.send(action);
        }
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        convert(rows(&self.0.state))
    }
    fn watcher_online(&self) {
        self.0.online.store(true, Ordering::Release);
    }
    fn watcher_offline(&self, _: ksni::OfflineReason) -> bool {
        self.0.online.store(false, Ordering::Release);
        true // Re-register when the desktop shell restarts.
    }
}

fn convert<const MENU: bool>(rows: Vec<Row>) -> Vec<MenuItem<Item<MENU>>> {
    rows.into_iter()
        .map(|row| match row {
            Row::Separator => MenuItem::Separator,
            Row::Branch(text, enabled, children) => SubMenu {
                label: label(&text),
                enabled,
                submenu: convert(children),
                ..Default::default()
            }
            .into(),
            Row::Item(text, action, checked, enabled) => {
                let activate = Box::new(move |item: &mut Item<MENU>| {
                    if enabled {
                        let _ = item.0.actions.send(action.clone());
                    }
                });
                match checked {
                    Some(checked) => CheckmarkItem {
                        label: label(&text),
                        enabled,
                        checked,
                        activate,
                        ..Default::default()
                    }
                    .into(),
                    None => StandardItem {
                        label: label(&text),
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

// ksni exposes ItemIsMenu as an associated constant. Re-register only when
// switching between native menu activation and a custom action.
enum Service {
    Menu(Handle<Item<true>>),
    Action(Handle<Item<false>>),
}

impl Service {
    fn start(model: &mut Model) -> Option<Self> {
        model.online = Arc::new(AtomicBool::new(true));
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

    fn refresh(&self, model: &Model) {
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

    pub(crate) fn update(&mut self, state: &State) -> Result<()> {
        let Some(service) = &self.service else {
            return Ok(());
        };
        // SNI has no menu-bar speed title. Ignore rate-only ticks so large
        // proxy menus aren't rebuilt and broadcast every second.
        let changed = self.artwork.update(state, 48, |rgba, _| {
            self.model.icon = icon(rgba);
            Ok(())
        })?;
        let old = &self.model.state;
        if !same_layout(old, state) || !same_values(old, state) {
            let menu = opens_menu(&state.tray_event);
            self.model.state = Arc::new(state.clone());
            if menu != matches!(service, Service::Menu(_)) {
                self.service = Service::start(&mut self.model);
            } else {
                service.refresh(&self.model);
            }
        } else if changed {
            service.refresh(&self.model);
        }
        Ok(())
    }

    pub(crate) fn set_icon(&mut self, png: &[u8], _: bool) -> Result<()> {
        self.model.icon = icon(pixels(png, 48)?);
        if let Some(service) = &self.service {
            service.refresh(&self.model);
        }
        Ok(())
    }

    pub(crate) fn poll(&self, actions: &mut Vec<Action>) {
        actions.extend(self.actions.try_iter());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray as _;

    #[test]
    fn callbacks_only_enqueue_actions() {
        let (actions, rx) = mpsc::channel();
        let mut item = Item::<false>(Model {
            state: Arc::new(State {
                tray_event: "tun_mode".into(),
                tray_menu: vec!["system_proxy".into()],
                ..State::default()
            }),
            icon: Icon {
                width: 1,
                height: 1,
                data: vec![255; 4],
            },
            actions,
            online: Arc::default(),
        });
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
