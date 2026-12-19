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
        format!("{} · {}", t("跟随系统", "System"), LOCALE.get().name)
    }
}
pub fn choices() -> Vec<(&'static str, &'static str)> {
    std::iter::once(("system", t("跟随系统", "System")))
        .chain(LANGUAGES.iter().map(|entry| (entry.tag, entry.name)))
        .collect()
}
pub fn rtl() -> bool {
    matches!(language(), "ar" | "fa")
}
pub fn t(zh: &'static str, en: &'static str) -> &'static str {
    LOCALE.get().text(zh, en)
}

fn bypass_error(line: &str) -> Option<String> {
    match line {
        "Proxy bypass exceeds 8192 bytes" => {
            return Some(
                t(
                    "代理绕过列表超过 8192 字节",
                    "Proxy bypass exceeds 8192 bytes",
                )
                .into(),
            );
        }
        "Empty proxy bypass list" => {
            return Some(t("代理绕过列表为空", "Empty proxy bypass list").into());
        }
        _ => {}
    }

    let (number, template) = if let Some(number) = line.strip_prefix("Invalid proxy bypass entry ")
    {
        (
            number,
            t(
                "第 {number} 条代理绕过规则无效",
                "Invalid proxy bypass entry {number}",
            ),
        )
    } else {
        let (number, reason) = line.strip_prefix("Proxy bypass entry ")?.split_once(": ")?;
        let template = match reason {
            "GNOME does not support <local>" => t(
                "第 {number} 条代理绕过规则：GNOME 不支持 <local>",
                "Proxy bypass entry {number}: GNOME does not support <local>",
            ),
            "use wildcards instead of CIDR on Windows" => t(
                "第 {number} 条代理绕过规则：在 Windows 上请用通配符代替 CIDR",
                "Proxy bypass entry {number}: use wildcards instead of CIDR on Windows",
            ),
            "too many entries" => t(
                "第 {number} 条代理绕过规则：规则数量超出上限",
                "Proxy bypass entry {number}: too many entries",
            ),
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

pub fn localized(value: &str) -> String {
    value
        .lines()
        .map(|line| {
            if let Some(message) = bypass_error(line) {
                return message;
            }
            if let Some(ports) = line.strip_prefix("Temporary port: ")
                && let Some((old, new)) = ports.split_once(" -> ")
                && old.parse::<u16>().is_ok()
                && new.parse::<u16>().is_ok()
            {
                return t(
                    "端口 {old} 已被占用，本次使用 {new}",
                    "Port {old} is busy. Using {new} for this session.",
                )
                .replace("{old}", old)
                .replace("{new}", new);
            }
            if let Some((zh, en)) = line.split_once(" · ")
                && zh.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
                && !en.contains('·')
            {
                LOCALE.get().text(zh, en).to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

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
