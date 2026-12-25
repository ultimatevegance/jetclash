use super::*;
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Default)]
pub(super) struct Rows(Rc<RefCell<Vec<(usize, Hitbox)>>>);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Target {
    group: usize,
    bounds: Bounds<Pixels>,
    clip: ContentMask<Pixels>,
}

#[derive(Debug, PartialEq)]
enum Motion {
    Keep,
    Cancel,
    Start(Target),
}

fn motion(pending: Option<Target>, hovered: Option<Target>, moved: bool, current: usize) -> Motion {
    let hovered = hovered.filter(|t| t.group != current);
    match hovered {
        _ if pending == hovered => Motion::Keep,
        Some(t) if moved => Motion::Start(t),
        _ => Motion::Cancel,
    }
}

impl Rows {
    pub(super) fn marker(&self, group: usize) -> impl IntoElement + use<> {
        let rows = self.clone();
        canvas(
            |bounds, w, _| w.insert_hitbox(bounds, HitboxBehavior::Normal),
            move |_, hit, _, _| rows.0.borrow_mut().push((group, hit)),
        )
        .absolute()
        .inset_0()
    }

    fn target(&self, w: &Window) -> Option<Target> {
        self.0.borrow().iter().find_map(|(group, hit)| {
            hit.is_hovered(w).then_some(Target {
                group: *group,
                bounds: hit.bounds,
                clip: hit.content_mask,
            })
        })
    }

    // Paint after the virtual list. Only actual pointer movement can arm a
    // timer; a row scrolling or appearing under a stationary cursor cannot.
    pub(super) fn listener(
        self,
        view: WeakEntity<JetClash>,
        visible: Arc<Vec<usize>>,
        current: usize,
        state: Arc<State>,
    ) -> impl IntoElement {
        canvas(
            |_, _, _| (),
            move |_, _, w, cx| {
                let rail = w.use_state(cx, |w, cx: &mut Context<Rail>| Rail {
                    _observers: [
                        cx.observe_window_activation(w, |r, _, _| r.cancel()),
                        cx.observe_window_visibility(w, |r, _, _, _| r.cancel()),
                        cx.observe_window_bounds(w, |r, _, _| r.cancel()),
                    ],
                    rows: Rows::default(),
                    visible: visible.clone(),
                    current,
                    state: state.clone(),
                    pointer: w.mouse_position(),
                    pending: None,
                });
                rail.update(cx, |r, _| {
                    if let Some((target, _)) = &r.pending
                        && (!same_snapshot(&visible, &r.visible, target.group)
                            || current != r.current
                            || !Arc::ptr_eq(&state, &r.state)
                            || !self.contains(*target))
                    {
                        r.cancel();
                    }
                    r.pointer = w.mouse_position();
                    r.rows = self;
                    r.visible = visible;
                    r.current = current;
                    r.state = state;
                });
                cancel_on::<MouseDownEvent>(w, rail.clone());
                cancel_on::<MouseExitEvent>(w, rail.clone());
                cancel_on::<ScrollEvent>(w, rail.clone());
                w.on_mouse_event(move |e: &MouseMoveEvent, phase, w, cx| {
                    if phase == DispatchPhase::Capture {
                        rail.update(cx, |r, cx| r.motion(e, &view, w, cx));
                    }
                });
            },
        )
        .absolute()
        .inset_0()
    }

    fn contains(&self, target: Target) -> bool {
        self.0.borrow().iter().any(|(group, hit)| {
            target.group == *group && target.bounds == hit.bounds && target.clip == hit.content_mask
        })
    }
}

fn cancel_on<E: MouseEvent>(w: &mut Window, rail: Entity<Rail>) {
    w.on_mouse_event(move |_: &E, phase, _, cx| {
        if phase == DispatchPhase::Capture {
            rail.update(cx, |r, _| r.cancel());
        }
    });
}

// GPUI drops keyed state when the rail disappears, including on page
// changes. Dropping the task cancels it; its closure only holds weak views.
struct Rail {
    _observers: [Subscription; 3],
    rows: Rows,
    visible: Arc<Vec<usize>>,
    current: usize,
    state: Arc<State>,
    pointer: Point<Pixels>,
    pending: Option<(Target, Task<()>)>,
}

fn active(w: &Window) -> bool {
    w.is_window_active() && w.is_window_hovered() && w.is_visible()
}

// Index::new allocates a fresh visible list on both filter and group changes.
// GLOBAL and its descendants are in path order, not sorted by index.
fn same_snapshot(visible: &Arc<Vec<usize>>, original: &Arc<Vec<usize>>, group: usize) -> bool {
    Arc::ptr_eq(visible, original) && visible.contains(&group)
}

impl Rail {
    fn cancel(&mut self) {
        self.pending = None;
    }

    fn motion(
        &mut self,
        e: &MouseMoveEvent,
        view: &WeakEntity<JetClash>,
        w: &Window,
        cx: &Context<Self>,
    ) {
        let moved = std::mem::replace(&mut self.pointer, e.position) != e.position;
        let hovered = self
            .rows
            .target(w)
            .filter(|_| e.pressed_button.is_none() && active(w));
        let target = match motion(
            self.pending.as_ref().map(|(t, _)| *t),
            hovered,
            moved,
            self.current,
        ) {
            Motion::Keep => return,
            Motion::Cancel => return self.cancel(),
            Motion::Start(t) => t,
        };
        self.cancel();
        let view = view.clone();
        let timer = cx
            .background_executor()
            .timer(Duration::from_millis(self.state.preferences.hover_delay));
        let task = cx.spawn_in(w, async move |rail, cx| {
            timer.await;
            let _ = rail.update_in(cx, |r, w, cx| {
                if !active(w) || r.rows.target(w) != Some(target) {
                    return;
                }
                let _ = view.update(cx, |app, cx| {
                    let Some(index) = app.proxies.index.as_ref() else {
                        return;
                    };
                    if !app.hover_ready()
                        || !Arc::ptr_eq(&app.state, &r.state)
                        || !same_snapshot(&index.visible, &r.visible, target.group)
                        || !Arc::ptr_eq(&index.groups, &app.groups)
                        || app.proxies.last_mode != Some(app.state.network.mode)
                        || app.proxies.group != app.proxies.last_group
                        || index.filters != app.proxy_filters(cx)
                        || index.active(&app.proxies.group) != Some(r.current)
                    {
                        return;
                    }
                    app.proxies.open(&app.groups[target.group].name);
                    cx.notify();
                });
            });
        });
        self.pending = Some((target, task));
    }
}

#[cfg(test)]
mod tests {
    use super::{Arc, Bounds, ContentMask, Motion, Rows, Target, motion, px, same_snapshot};

    fn row(group: usize) -> Target {
        Target {
            group,
            bounds: Bounds::default(),
            clip: ContentMask::default(),
        }
    }

    #[test]
    fn movement_within_a_row_keeps_its_deadline_but_crossing_rows_replaces_it() {
        let (a, b) = (row(1), row(2));
        assert_eq!(motion(None, Some(a), true, 0), Motion::Start(a));
        assert_eq!(motion(Some(a), Some(a), true, 0), Motion::Keep);
        assert_eq!(motion(Some(a), Some(b), true, 0), Motion::Start(b));
        assert_eq!(motion(Some(b), Some(a), true, 0), Motion::Start(a));
        assert_eq!(motion(Some(a), None, true, 0), Motion::Cancel);
        assert_eq!(motion(Some(a), Some(b), true, 2), Motion::Cancel);
    }

    #[test]
    fn stationary_pointer_cannot_arm_or_follow_a_recycled_row() {
        let a = row(1);
        let mut shifted = a;
        shifted.bounds.origin.y = px(1.);
        assert_eq!(motion(None, Some(a), false, 0), Motion::Cancel);
        assert_eq!(motion(Some(a), Some(shifted), false, 0), Motion::Cancel);
        assert_eq!(motion(Some(a), Some(row(2)), false, 0), Motion::Cancel);
        assert!(!Rows::default().contains(a));
    }

    #[test]
    fn same_indices_after_a_refresh_or_filter_change_are_not_the_same_snapshot() {
        let visible = Arc::new(vec![4, 2, 0]);
        let refreshed = Arc::new(vec![4, 2, 0]);
        assert!(same_snapshot(&visible, &visible, 4));
        assert!(same_snapshot(&visible, &visible.clone(), 2));
        assert!(!same_snapshot(&visible, &visible, 1));
        assert!(!same_snapshot(&refreshed, &visible, 2));
    }
}
