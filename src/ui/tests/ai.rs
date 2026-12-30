//! AI route health is separate from media availability. All observations
//! belong to a specific test path and share the normal result lifecycle.
use super::*;
use checks::{Finding, Level, Observation as O, Profile, Request, Service, Target};
use gpui_kit::{base::TestSupportExt, component::tooltip::Tooltip};
use labels::{
    concise, explain, flag_text, flags, health_score, name, owner, place, points, source, title,
    tone,
};

mod labels;
#[cfg(test)]
mod tests;
mod view;

pub(super) fn status(row: &Finding, p: Palette) -> (String, Rgba) {
    let color = match &row.result {
        O::Reputation(profile) => labels::health_color(health_score(profile), p),
        _ => tone(row.level(), p),
    };
    (concise(row), color)
}

pub(super) fn detail(row: &Finding) -> String {
    format!("{}\n{}", source(row.target), explain(row))
}

pub(super) fn history_title(key: &str) -> String {
    Target::all()
        .find(|target| target.id() == key)
        .map(title)
        .unwrap_or_else(|| Tab::Ai.label().to_owned())
}

// History has one subtitle line. Keep the full explanation in the dialog
// and give the score and address families separate space in the list.
pub(super) fn history_summary(row: &Finding, status: &mut String) -> String {
    let host = source(row.target);
    match &row.result {
        O::Reputation(p) => {
            *status = points(health_score(p));
            [p.ip.to_string(), place(p), owner(p)]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ")
        }
        O::DualStack { v4, v6 } => {
            *status = labels::family_verdict(v4, v6).into();
            labels::families(v4, v6)
        }
        O::Http { code, .. } => format!("{host} · HTTP {code}"),
        O::Region { ip: Some(ip), .. } => format!("{host} · {ip}"),
        _ => host.into(),
    }
}

impl Diagnostics {
    fn ai_reading(&self, path: TestPath, target: Target) -> Option<&Reading> {
        self.latest
            .iter()
            .rev()
            .find(|r| r.path == path && r.kind == Some(Tab::Ai) && r.key == target.id())
            .map(Arc::as_ref)
    }

    // Compare only contemporaneous observations on the same route. A
    // single-row recheck must not accuse an older route of splitting traffic.
    fn same_exit(&self, path: TestPath, target: Target) -> Option<bool> {
        if !matches!(target, Target::Region(_)) {
            return None;
        }
        let base = self.ai_reading(path, Target::Reputation)?;
        let edge = self.ai_reading(path, target)?;
        if base.ai_batch.is_none() || base.ai_batch != edge.ai_batch {
            return None;
        }
        match (&base.result, &edge.result) {
            (
                Outcome::Ai(Finding {
                    result: O::Reputation(p),
                    ..
                }),
                Outcome::Ai(Finding {
                    result: O::Region { ip: Some(ip), .. },
                    ..
                }),
            ) if p.ip.is_ipv4() == ip.is_ipv4() => Some(p.ip == *ip),
            _ => None,
        }
    }

    // Whitelist fields instead of copying the visible cells. Neither user
    // preferences nor arbitrary provider/error strings go on the clipboard.
    fn ai_report(&self, path: TestPath) -> String {
        let mut lines = vec![format!(
            "JetClash · {} · {}",
            Tab::Ai.label(),
            choice(path).label()
        )];
        for target in Target::all() {
            let Some(reading) = self.ai_reading(path, target) else {
                continue;
            };
            let result = match &reading.result {
                Outcome::Ai(row) => match &row.result {
                    O::Http { code, ms } => format!("HTTP {code} · {ms} ms"),
                    O::Reputation(profile) => {
                        let flags = flags(profile)
                            .map(|(label, value)| format!("{label} {}", flag_text(value)))
                            .join(" · ");
                        format!("{} · IPQuery · {flags}", points(health_score(profile)))
                    }
                    O::DualStack { v4, v6 } => labels::family_verdict(v4, v6).to_owned(),
                    O::Region { .. } => match row.level() {
                        Level::Pass => t("Region OK"),
                        Level::Warning => t("Not listed"),
                        _ => t("Unknown"),
                    }
                    .to_owned(),
                    _ => concise(row),
                },
                _ => t("Route unconfirmed").into(),
            };
            let mut line = format!("{} · {} · {result}", reading.time, title(target));
            if let Some(same) = self.same_exit(path, target) {
                line.push_str(" · ");
                line.push_str(exit_label(same));
            }
            lines.push(line);
        }
        lines.join("\n")
    }
}

fn exit_label(same: bool) -> &'static str {
    if same {
        t("Same IP")
    } else {
        t("Different IP")
    }
}

impl JetClash {
    fn ai_reading(&self, target: Target) -> Option<&Reading> {
        self.diagnostics.ai_reading(self.test_path(), target)
    }

    pub(super) fn ai_controls(
        &self,
        actions: Div,
        p: Palette,
        width: f32,
        cx: &Context<Self>,
    ) -> Div {
        let has_results = Target::all().any(|target| self.ai_reading(target).is_some());
        actions
            .when(has_results, |s| {
                let label = t("Copy redacted report");
                let button = if width >= 860. && (!i18n::rtl() || width >= 990.) {
                    action("ai-copy", label, Some(Icon::Copy), false, p)
                } else {
                    tool("ai-copy", label, Icon::Copy, p)
                };
                s.child(button.on_click(cx.listener(|app, _, _, cx| {
                    app.copy(app.diagnostics.ai_report(app.test_path()), cx)
                })))
            })
            .map(|s| {
                if self.probing(&Probe::Ai(Request::All)) {
                    s.child(progress(p))
                } else {
                    s.child(
                        action("ai-all", t("Run all checks"), Some(Icon::Play), true, p).on_click(
                            cx.listener(|app, _, _, cx| app.probe(Probe::Ai(Request::All), cx)),
                        ),
                    )
                }
            })
    }

    fn ai_retry(&self, target: Target, p: Palette, cx: &Context<Self>) -> Div {
        let probe = Probe::Ai(Request::One(target));
        let slot = center().size(px(32.)).flex_shrink_0();
        if self.probing(&probe) {
            return slot.child(
                center()
                    .size_full()
                    .id(format!("ai-busy-{}", target.id()))
                    .test_support()
                    .role(Role::Group)
                    .aria_label(format!("{} · {}", t("Testing…"), title(target)))
                    .child(icon(Icon::Pulse, 17., p.blue)),
            );
        }
        let glyph = if self.ai_reading(target).is_some() {
            Icon::Refresh
        } else {
            Icon::Play
        };
        slot.child(
            tool(
                format!("ai-run-{}", target.id()),
                format!("{} · {}", t("Test"), title(target)),
                glyph,
                p,
            )
            .on_click(cx.listener(move |app, _, _, cx| app.probe(probe.clone(), cx))),
        )
    }

    fn ai_help(&self, target: Target) -> String {
        let hide = self.display_preferences().hide_public_ip;
        let endpoint = source(target);
        let Some(r) = self.ai_reading(target) else {
            let detail = match target {
                Target::Reputation => labels::health_note(),
                Target::ProxyEnv => t(
                    "Only proxy variables inherited by JetClash were checked. Verify your terminal separately.",
                ),
                Target::Cli(_) => t(
                    "Checked PATH and common install locations without running the command. Terminal settings can differ.",
                ),
                _ => t("Untested"),
            };
            return format!("{endpoint}\n{detail}");
        };
        let value = match r.result.displayed(hide) {
            Outcome::Ai(row) => format!("{}\n{}", concise(row), explain(row)),
            Outcome::HiddenAddress => match &r.result {
                Outcome::Ai(row) if let O::Reputation(profile) = &row.result => {
                    format!(
                        "{}\n{}",
                        concise(row),
                        labels::profile_detail(profile, true)
                    )
                }
                _ => t("Public IP hidden").into(),
            },
            other => other.detail(),
        };
        let mut detail = format!("{} · {}\n{endpoint}\n\n{value}", r.time, r.path());
        if !hide && let Some(same) = self.diagnostics.same_exit(r.path, target) {
            detail.push_str(&format!("\n\nIPQuery · {}", exit_label(same)));
            if !same {
                detail.push('\n');
                detail.push_str(t(
                    "Routing rules or rotating exits can give this service a different IP.",
                ));
            }
        }
        detail
    }
}
