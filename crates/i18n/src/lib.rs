//! The desktop UI and native tray use the same offline messages and locale tags.
use std::{collections::HashMap, sync::LazyLock};

type Messages = HashMap<String, String>;

pub struct Language {
    pub tag: &'static str,
    pub name: &'static str,
    messages: Option<&'static LazyLock<Messages>>,
}

impl Language {
    pub fn text<'a>(&'static self, zh: &'a str, en: &'a str) -> &'a str {
        match self.tag {
            "zh-CN" => zh,
            "en" => en,
            _ => self
                .messages
                .and_then(|data| data.get(en))
                .map_or(en, String::as_str),
        }
    }
}

macro_rules! language {
    ($tag:literal,$name:literal) => {{
        // Parse a catalog only when first selected. The other languages occupy
        // read-only executable pages and need no per-frame translation work.
        static DATA: LazyLock<Messages> = LazyLock::new(|| {
            serde_json::from_str(include_str!(concat!("../locales/", $tag, ".json")))
                .expect("invalid embedded JetClash translations")
        });
        Language {
            tag: $tag,
            name: $name,
            messages: Some(&DATA),
        }
    }};
}

pub static ENGLISH: Language = Language {
    tag: "en",
    name: "English",
    messages: None,
};
pub static LANGUAGES: &[&Language] = &[
    &ENGLISH,
    &Language {
        tag: "zh-CN",
        name: "简体中文",
        messages: None,
    },
    &language!("zh-TW", "繁體中文"),
    &language!("ja", "日本語"),
    &language!("ko", "한국어"),
    &language!("de", "Deutsch"),
    &language!("es", "Español"),
    &language!("ru", "Русский"),
    &language!("id", "Bahasa Indonesia"),
    &language!("tr", "Türkçe"),
    &language!("ar", "العربية"),
    &language!("fa", "فارسی"),
    &language!("tt", "Татарча"),
];

/// Match BCP 47 tags, POSIX locale names and Verge's legacy codes. A script
/// subtag overrides the region, e.g. a Simplified Chinese user living in HK.
pub fn lookup(input: &str) -> Option<&'static Language> {
    let raw = input.trim().split(['.', '@']).next()?.to_ascii_lowercase();
    let mut tags = raw.split(['-', '_']);
    let tag = match tags.next()? {
        "zh" => {
            let mut traditional = false;
            for part in tags.take_while(|part| part.len() > 1) {
                match part {
                    "hant" => {
                        traditional = true;
                        break;
                    }
                    "hans" => {
                        traditional = false;
                        break;
                    }
                    "tw" | "hk" | "mo" => traditional = true,
                    _ => {}
                }
            }
            if traditional { "zh-TW" } else { "zh-CN" }
        }
        "zhtw" => "zh-TW",
        "zhcn" => "zh-CN",
        "jp" => "ja",
        "in" => "id",
        code => code,
    };
    LANGUAGES.iter().copied().find(|l| l.tag == tag)
}

pub fn resolve(
    preference: &str,
    system: impl IntoIterator<Item = impl AsRef<str>>,
) -> &'static Language {
    lookup(preference)
        .or_else(|| system.into_iter().find_map(|tag| lookup(tag.as_ref())))
        .unwrap_or(&ENGLISH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_region_and_legacy_aliases() {
        for (source, expected) in [
            ("zh", "zh-CN"),
            ("zh-Hans-HK", "zh-CN"),
            ("zh_Hant_CN", "zh-TW"),
            ("zh_HK.UTF-8", "zh-TW"),
            ("zh-MO", "zh-TW"),
            ("zh-SG", "zh-CN"),
            ("zhtw", "zh-TW"),
            ("zh-CN-u-rg-twzzzz", "zh-CN"),
            ("jp", "ja"),
            ("ja-JP", "ja"),
            ("en_GB.utf8", "en"),
            ("es-419", "es"),
            ("tt_RU@latin", "tt"),
            ("in-ID", "id"),
            ("ar-SA", "ar"),
            ("fa_IR", "fa"),
        ] {
            assert_eq!(lookup(source).unwrap().tag, expected, "{source}");
        }
        assert!(lookup("system").is_none());
    }

    #[test]
    fn explicit_choice_wins_then_first_supported_system_language_then_english() {
        assert_eq!(resolve("de", ["en", "ru"]).tag, "de");
        assert_eq!(resolve("system", ["fr-CA", "ko-KR", "zh"]).tag, "ko");
        assert_eq!(resolve("system", ["zh-Hant-TW", "zh-CN"]).tag, "zh-TW");
        assert_eq!(resolve("system", ["C", "POSIX"]).tag, "en");
        assert_eq!(resolve("unknown", ["es"]).tag, "es");
    }
}
