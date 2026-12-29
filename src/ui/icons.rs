//! Phosphor 2.1.1 glyphs and local diagnostic service marks.
//! See assets/phosphor/LICENSE and packaging/NOTICES.md.

pub const CLAUDE: &str = "brands/claude.svg";
pub const OPENAI: &str = "brands/openai.svg";

macro_rules! icons {
    ($($name:ident => $file:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Icon { $($name),+ }
        impl Icon {
            pub fn path(self) -> &'static str {
                match self { $(Self::$name => concat!("phosphor/", $file, ".svg")),+ }
            }
        }
        pub fn load(path:&str)->Option<&'static [u8]>{
            match path{
                CLAUDE => Some(include_bytes!("../../assets/brands/claude.svg")),
                OPENAI => Some(include_bytes!("../../assets/brands/openai.svg")),
                $(concat!("phosphor/", $file, ".svg") => Some(include_bytes!(concat!("../../assets/phosphor/", $file, ".svg"))),)+
                _=>None,
            }
        }
    };
}
icons! {
    Home => "squares-four-duotone", Proxies => "paper-plane-tilt-duotone",
    Profiles => "stack-duotone", Connections => "plugs-connected-duotone",
    Rules => "git-branch-duotone", Log => "terminal-window-duotone",
    Tests => "broadcast-duotone", Settings => "sliders-horizontal-duotone",
    Sun => "sun-duotone", Moon => "moon-duotone", Monitor => "desktop-duotone",
    Gear => "gear-six-duotone", World => "globe-hemisphere-west-duotone",
    Shield => "shield-check-duotone", Network => "share-network-duotone",
    Power => "power-bold", Pulse => "pulse-bold", Trend => "chart-line-up-duotone",
    Info => "info-duotone", Warning => "warning-circle-duotone",
    Pin => "push-pin-duotone", Star => "star-duotone", Favorite => "star-fill",
    Cloud => "cloud-duotone",
    Download => "cloud-arrow-down-duotone", Archive => "archive-duotone",
    Server => "hard-drives-duotone", Cpu => "cpu-duotone",
    Code => "code-duotone", Brackets => "brackets-curly-duotone",
    File => "file-text-duotone", Folder => "folder-open-duotone",
    List => "list-bold", Collapse => "sidebar-simple-duotone",
    Sort => "sort-ascending-bold",
    Search => "magnifying-glass-bold", Plus => "plus-bold",
    Refresh => "arrows-clockwise-bold", Check => "check-bold", X => "x-bold",
    CheckCircle => "check-circle-duotone", Stop => "stop-circle-duotone",
    Play => "play-fill", Pause => "pause-fill", Bolt => "lightning-duotone",
    ArrowUp => "arrow-up-bold", ArrowDown => "arrow-down-bold",
    Right => "caret-right-bold",
    Left => "caret-left-bold", Down => "caret-down-bold", Up => "caret-up-bold",
    Edit => "pencil-simple-duotone", Copy => "copy-duotone", Trash => "trash-simple-duotone",
    Paste => "clipboard-text-duotone", Dots => "dots-three-bold", Link => "link-simple-bold",
    Clock => "clock-duotone", Gauge => "gauge-duotone", Key => "key-duotone",
    Globe => "globe-duotone", Export => "export-duotone", External => "arrow-square-out-bold",
    Keyboard => "keyboard-duotone", Palette => "palette-duotone",
    Eye => "eye-duotone", EyeOff => "eye-slash-duotone", History => "clock-counter-clockwise-duotone",
    Branch => "tree-structure-duotone", Circle => "circle-bold",
    Rocket => "rocket-launch-duotone", Wifi => "wifi-high-duotone",
    Music => "music-notes-duotone", Film => "film-slate-duotone", Chat => "chat-teardrop-dots-duotone",
    Video => "youtube-logo-duotone", Terminal => "terminal-duotone",
    Database => "database-duotone", Tray => "tray-duotone", Wrench => "wrench-duotone",
    Split => "arrows-split-duotone", Locate => "crosshair-duotone",
}
