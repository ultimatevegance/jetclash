// SPDX-License-Identifier: GPL-3.0-only
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayStyle {
    #[default]
    FlyCat,
    PurpleJet,
    PaperPlane,
    Paw,
    Rocket,
    Cat,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayColor {
    /// Monochrome glyph and marks, using AppKit templates on macOS.
    Mono,
    /// Monochrome glyph with colored mode and routing marks.
    #[default]
    Status,
    Colored,
}

impl TrayStyle {
    pub const ALL: [Self; 6] = [
        Self::FlyCat,
        Self::PurpleJet,
        Self::PaperPlane,
        Self::Paw,
        Self::Rocket,
        Self::Cat,
    ];

    pub(crate) fn png(self, color: TrayColor) -> &'static [u8] {
        match color {
            TrayColor::Mono | TrayColor::Status => self.template_png(),
            TrayColor::Colored => self.preview_png(),
        }
    }

    /// Monochrome artwork. Tint the alpha mask with the current foreground color.
    pub fn template_png(self) -> &'static [u8] {
        match self {
            Self::PurpleJet => include_bytes!("../../../assets/tray/purple-jet-template.png"),
            Self::PaperPlane => {
                include_bytes!("../../../assets/tray/paper-plane-template.png")
            }
            Self::Paw => include_bytes!("../../../assets/tray/paw-template.png"),
            Self::Rocket => include_bytes!("../../../assets/tray/rocket-template.png"),
            Self::Cat => include_bytes!("../../../assets/tray/cat-template.png"),
            Self::FlyCat => include_bytes!("../../../assets/tray-template.png"),
        }
    }

    /// Full-color artwork without the runtime status marks.
    pub fn preview_png(self) -> &'static [u8] {
        match self {
            Self::PurpleJet => include_bytes!("../../../assets/tray/purple-jet.png"),
            Self::PaperPlane => include_bytes!("../../../assets/tray/paper-plane.png"),
            Self::Paw => include_bytes!("../../../assets/tray/paw.png"),
            Self::Rocket => include_bytes!("../../../assets/tray/rocket.png"),
            Self::Cat => include_bytes!("../../../assets/tray/cat.png"),
            #[cfg(target_os = "macos")]
            Self::FlyCat => include_bytes!("../../../assets/tray/flycat.png"),
            #[cfg(not(target_os = "macos"))]
            Self::FlyCat => include_bytes!("../../../assets/tray.png"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_distinct_and_decodable() {
        assert_eq!(TrayStyle::default(), TrayStyle::FlyCat);
        for color in [TrayColor::Mono, TrayColor::Colored, TrayColor::Status] {
            let mut seen = std::collections::HashSet::new();
            for (style, name) in [
                (TrayStyle::FlyCat, "fly_cat"),
                (TrayStyle::PurpleJet, "purple_jet"),
                (TrayStyle::PaperPlane, "paper_plane"),
                (TrayStyle::Paw, "paw"),
                (TrayStyle::Rocket, "rocket"),
                (TrayStyle::Cat, "cat"),
            ] {
                assert_eq!(serde_json::to_value(style).unwrap(), name);
                let bytes = style.png(color);
                assert!(seen.insert(bytes));
                assert!(image::load_from_memory(bytes).is_ok());
            }
        }
    }
}
