use gpui::{prelude::*, *};
use gpui_kit::base::TestSupportExt;

/// Multiline inputs otherwise consume both keys for indentation before
/// `capture_key_down` runs. Reuse Kit's root actions so wrapping, reveal
/// and modal containment follow the same path as Tab from a button.
pub(super) fn bind_modal_tabs(cx: &mut App) {
    let context = KeyBindingContextPredicate::parse("JetClashModal > Input").unwrap();
    let context = std::rc::Rc::new(context);
    for (key, name) in [("tab", "root::Tab"), ("shift-tab", "root::TabPrev")] {
        // gpui-base registers these actions but its root module is private.
        let action = cx.build_action(name, None).expect("GPUI Kit root action");
        let binding = KeyBinding::load(key, action, Some(context.clone()), false, None, cx)
            .expect("valid Tab binding");
        cx.bind_keys([binding]);
    }
}

/// Bind at layout time, when the full ID path (including list and modal
/// ancestors) is available. GPUI Kit cannot observe implicit focus handles.
#[derive(IntoElement)]
pub struct Button {
    inner: Stateful<Div>,
    focus: Option<FocusHandle>,
    tab_stop: bool,
}

impl Button {
    pub(super) fn new(inner: Stateful<Div>) -> Self {
        Self {
            inner,
            focus: None,
            tab_stop: true,
        }
    }
}

impl RenderOnce for Button {
    fn render(self, w: &mut Window, cx: &mut App) -> impl IntoElement {
        let handle = self.focus.unwrap_or_else(|| {
            let id = Element::id(&self.inner).expect("buttons have stable IDs");
            w.with_global_id(id, |path, w| {
                w.with_element_state(path, |previous: Option<FocusHandle>, _| {
                    let handle = previous.unwrap_or_else(|| cx.focus_handle());
                    (handle.clone(), handle)
                })
            })
        });
        self.inner
            .test_support()
            .track_focus(&handle.tab_stop(self.tab_stop))
    }
}

impl InteractiveElement for Button {
    fn interactivity(&mut self) -> &mut Interactivity {
        self.inner.interactivity()
    }

    fn track_focus(mut self, handle: &FocusHandle) -> Self {
        self.focus = Some(handle.clone());
        self
    }

    fn tab_stop(mut self, enabled: bool) -> Self {
        self.tab_stop = enabled;
        self
    }
}

impl StatefulInteractiveElement for Button {}

impl Styled for Button {
    fn style(&mut self) -> &mut StyleRefinement {
        self.inner.style()
    }
}

impl ParentElement for Button {
    fn extend(&mut self, children: impl IntoIterator<Item = AnyElement>) {
        self.inner.extend(children);
    }
}
