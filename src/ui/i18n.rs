use gpui::App;
use gpui_kit::base::LayoutDirection;
use jetclash_i18n::{ENGLISH, LANGUAGES, Language, resolve};
use std::cell::Cell;

thread_local! {
    static LOCALE: Cell<&'static Language> = const { Cell::new(&ENGLISH) };
}

pub fn activate(preference: &str, cx: &mut App) -> bool {
    // A driver run can model the OS language without mutating system defaults.
    let simulated = super::driven()
        .then(|| std::env::var("JETCLASH_LANG").ok())
        .flatten();
    let next = if let Some(tag) = simulated {
        resolve(preference, [tag])
    } else {
        resolve(preference, sys_locale::get_locales())
    };
    let old = LOCALE.replace(next);
    gpui_kit::component::set_locale(next.tag);
    LayoutDirection::from_locale(next.tag).set_global(cx);
    old.tag != next.tag
}
pub fn language() -> &'static str {
    LOCALE.get().tag
}
pub fn language_name(preference: &str) -> String {
    if let Some(active) = jetclash_i18n::lookup(preference) {
        active.name.into()
    } else {
        format!("{} · {}", t("System"), LOCALE.get().name)
    }
}
pub fn choices() -> Vec<(&'static str, &'static str)> {
    std::iter::once(("system", t("System")))
        .chain(LANGUAGES.iter().map(|entry| (entry.tag, entry.name)))
        .collect()
}
pub fn rtl() -> bool {
    matches!(language(), "ar" | "fa")
}
pub fn t(key: &'static str) -> &'static str {
    LOCALE.get().tr(key)
}

fn canonical_usize(raw: &str) -> Option<usize> {
    if raw.starts_with(['+', '0']) && raw != "0" {
        return None;
    }
    raw.parse::<usize>().ok()
}

fn bypass_error(line: &str) -> Option<String> {
    match line {
        "Proxy bypass exceeds 8192 bytes" => {
            return Some(t("Proxy bypass exceeds 8192 bytes").into());
        }
        "Empty proxy bypass list" => {
            return Some(t("Empty proxy bypass list").into());
        }
        _ => {}
    }

    let (number, template) = if let Some(number) = line.strip_prefix("Invalid proxy bypass entry ")
    {
        (number, t("Invalid proxy bypass entry {number}"))
    } else {
        let (number, reason) = line.strip_prefix("Proxy bypass entry ")?.split_once(": ")?;
        let template = match reason {
            "GNOME does not support <local>" => {
                t("Proxy bypass entry {number}: GNOME does not support <local>")
            }
            "use wildcards instead of CIDR on Windows" => {
                t("Proxy bypass entry {number}: use wildcards instead of CIDR on Windows")
            }
            "too many entries" => t("Proxy bypass entry {number}: too many entries"),
            _ => return None,
        };
        (number, template)
    };
    // Only interpolate the canonical position emitted by the validator.
    if number.starts_with(['+', '0']) {
        return None;
    }
    let position = number.parse::<usize>().ok()?;
    Some(template.replace("{number}", &position.to_string()))
}

fn runtime_error(line: &str) -> Option<String> {
    if let Some(translated) = LOCALE.get().try_tr(line) {
        return Some(translated.to_owned());
    }
    // Runtime error chains combine fixed messages with ": ". Never translate
    // fragments of opaque provider data or arbitrary system error strings.
    if line.contains(": ") && line.len() <= 1024 {
        let locale = LOCALE.get();
        if let Some(messages) = line
            .splitn(4, ": ")
            .map(|part| locale.try_tr(part))
            .collect::<Option<Vec<_>>>()
        {
            return Some(messages.join(" "));
        }
    }
    if let Some(message) = bypass_error(line) {
        return Some(message);
    }
    if let Some(ports) = line.strip_prefix("Temporary port: ")
        && let Some((old, new)) = ports.split_once(" -> ")
        && old.parse::<u16>().is_ok()
        && new.parse::<u16>().is_ok()
    {
        return Some(
            t("Port {old} is busy. Using {new} for this session.")
                .replace("{old}", old)
                .replace("{new}", new),
        );
    }
    if let Some(coords) = line
        .strip_prefix("Invalid state file (")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((l, c)) = coords.split_once(':')
        && canonical_usize(l).is_some()
        && canonical_usize(c).is_some()
    {
        return Some(
            t("Invalid state file ({line}:{column})")
                .replace("{line}", l)
                .replace("{column}", c),
        );
    }
    if let Some(kind) = line.strip_suffix(" · Invalid YAML") {
        let kind = translate_line(kind);
        return Some(t("{kind} · Invalid YAML").replace("{kind}", &kind));
    }
    if let Some(kind) = line.strip_suffix(" · Expected YAML mapping") {
        let kind = translate_line(kind);
        return Some(t("{kind} · Expected YAML mapping").replace("{kind}", &kind));
    }
    if let Some(prefix) = line.strip_suffix("; Core stopped; original system proxy restored") {
        return Some(format!(
            "{}; {}",
            translate_line(prefix),
            t("Core stopped; original system proxy restored")
        ));
    }
    if let Some(prefix) = line.strip_suffix("; No running core") {
        return Some(format!(
            "{}; {}",
            translate_line(prefix),
            t("No running core")
        ));
    }
    if let Some((prefix, detail)) = line.split_once("; Core stopped; system proxy restore failed: ")
    {
        let tail = t("Core stopped; system proxy restore failed: {detail}")
            .replace("{detail}", &translate_line(detail));
        return Some(format!("{}; {tail}", translate_line(prefix)));
    }
    if let Some((prefix, detail)) = line.split_once("; Stop the core manually: ") {
        let tail =
            t("Stop the core manually: {detail}").replace("{detail}", &translate_line(detail));
        return Some(format!("{}; {tail}", translate_line(prefix)));
    }
    if let Some(detail) = line.strip_prefix("Recovery failed: ") {
        return Some(t("Recovery failed: {detail}").replace("{detail}", &translate_line(detail)));
    }
    if let Some(detail) = line.strip_prefix("Stop the core manually: ") {
        return Some(
            t("Stop the core manually: {detail}").replace("{detail}", &translate_line(detail)),
        );
    }
    if let Some(detail) = line.strip_prefix("Core stopped; system proxy restore failed: ") {
        return Some(
            t("Core stopped; system proxy restore failed: {detail}")
                .replace("{detail}", &translate_line(detail)),
        );
    }
    if let Some(detail) = line.strip_prefix("Invalid configuration. ") {
        return Some(
            t("Invalid configuration. {detail}").replace("{detail}", &translate_line(detail)),
        );
    }
    if let Some(detail) = line.strip_prefix("Process exited. ") {
        return Some(t("Process exited. {detail}").replace("{detail}", &translate_line(detail)));
    }
    if let Some(port) = line.strip_prefix("Port already in use: ")
        && port.parse::<u16>().is_ok()
    {
        return Some(t("Port already in use: {port}").replace("{port}", port));
    }
    if let Some(port) = line.strip_prefix("Listener not ready: ")
        && port.parse::<u16>().is_ok()
    {
        return Some(t("Listener not ready: {port}").replace("{port}", port));
    }
    if let Some(count) = line.strip_suffix(" profile updates failed")
        && canonical_usize(count).is_some()
    {
        return Some(t("{count} profile updates failed").replace("{count}", count));
    }
    if let Some(counts) = line.strip_suffix(" provider updates failed")
        && let Some((count, total)) = counts.split_once('/')
        && canonical_usize(count).is_some()
        && canonical_usize(total).is_some()
    {
        return Some(
            t("{count}/{total} provider updates failed")
                .replace("{count}", count)
                .replace("{total}", total),
        );
    }
    if let Some(number) = line.strip_prefix("Imported profile ")
        && canonical_usize(number).is_some()
    {
        return Some(t("Imported profile {number}").replace("{number}", number));
    }
    None
}

fn translate_line(line: &str) -> String {
    runtime_error(line).unwrap_or_else(|| line.to_owned())
}

pub fn localized(value: &str) -> String {
    value
        .lines()
        .map(translate_line)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_known_tun_error_chains_without_touching_unknown_details() {
        let previous = LOCALE.replace(jetclash_i18n::lookup("zh-CN").unwrap());
        let unknown = "TUN service disconnected.: private.test: No TUN cleanup receipt.";
        let raw = localized(unknown);
        let message = localized(
            "TUN service disconnected.: Could not confirm TUN cleanup. Check the core, system proxy, routes and DNS.: No TUN cleanup receipt.",
        );
        LOCALE.set(previous);
        assert_eq!(raw, unknown);
        assert_eq!(
            message,
            "TUN 服务连接已中断。 无法确认 TUN 已清理。请检查内核、系统代理、路由和 DNS。 未收到 TUN 清理确认。"
        );
    }

    #[test]
    fn translates_bypass_errors_line_by_line() {
        let previous = LOCALE.replace(jetclash_i18n::lookup("zh-TW").unwrap());
        let actual = localized(
            "Proxy bypass exceeds 8192 bytes\nEmpty proxy bypass list\n\
             Invalid proxy bypass entry 7\n\
             Proxy bypass entry 2: GNOME does not support <local>\n\
             Proxy bypass entry 3: use wildcards instead of CIDR on Windows\n\
             Proxy bypass entry 1025: too many entries",
        );
        LOCALE.set(previous);
        assert_eq!(
            actual,
            "代理例外清單超過 8192 位元組\n代理例外清單為空\n\
             第 7 條代理例外規則無效\n\
             第 2 條代理例外規則：GNOME 不支援 <local>\n\
             第 3 條代理例外規則：在 Windows 上請使用萬用字元取代 CIDR\n\
             第 1025 條代理例外規則：規則數量超過上限"
        );
    }

    #[test]
    fn translates_catalog_and_parameterized_runtime_errors() {
        let previous = LOCALE.replace(jetclash_i18n::lookup("zh-CN").unwrap());
        let actual = localized(
            "Mode mismatch\n\
             Port already in use: 7897\n\
             Recovery failed: Mode mismatch; Core stopped; original system proxy restored\n\
             2/5 provider updates failed\n\
             Invalid TUN stack",
        );
        LOCALE.set(previous);
        assert_eq!(
            actual,
            "代理模式未生效\n\
             端口 7897 已被占用\n\
             恢复先前配置失败：代理模式未生效; 内核已停止，系统代理已恢复\n\
             提供器更新失败（2/5）\n\
             无效的 TUN 协议栈"
        );
    }

    #[test]
    fn rejects_noncanonical_positions_and_unrecognized_reasons() {
        for line in [
            "Invalid proxy bypass entry 0",
            "Invalid proxy bypass entry +2",
            "Invalid proxy bypass entry 02",
            "Invalid proxy bypass entry 2: private.test",
            "Proxy bypass entry private.test: too many entries",
            "Proxy bypass entry 2: too many entries (private.test)",
            "Empty proxy bypass list: private.test",
        ] {
            assert_eq!(bypass_error(line), None);
        }
    }
}
