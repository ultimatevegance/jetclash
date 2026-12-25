//! Fixed first-party project endpoints. The application ships this index,
//! never the third-party lists. An imported profile cannot add download URLs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    Domain,
    Cidr,
    Process,
}

impl Behavior {
    pub fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Cidr => "ipcidr",
            Self::Process => "classical",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Publisher {
    Meta,
    Loyalsoldier,
    Hagezi,
    Gaoyifan,
}

impl Publisher {
    pub fn repository(self) -> &'static str {
        match self {
            Self::Meta => "MetaCubeX/meta-rules-dat",
            Self::Loyalsoldier => "Loyalsoldier/clash-rules",
            Self::Hagezi => "hagezi/dns-blocklists",
            Self::Gaoyifan => "gaoyifan/china-operator-ip",
        }
    }
    pub fn license(self) -> String {
        let branch = if self == Self::Hagezi {
            "main"
        } else {
            "master"
        };
        format!(
            "https://github.com/{}/blob/{branch}/LICENSE",
            self.repository()
        )
    }
    pub fn license_name(self) -> &'static str {
        if self == Self::Gaoyifan {
            "MIT"
        } else {
            "GPL-3.0"
        }
    }
}

#[non_exhaustive]
pub struct Source {
    pub id: &'static str,
    pub publisher: Publisher,
    pub behavior: Behavior,
    pub file: &'static str,
}

impl Source {
    pub fn url(&self) -> String {
        let directory = match self.publisher {
            Publisher::Meta => "meta/geo/geosite",
            Publisher::Loyalsoldier => "release",
            Publisher::Hagezi => "main/wildcard",
            Publisher::Gaoyifan => "ip-lists",
        };
        format!(
            "https://raw.githubusercontent.com/{}/{directory}/{}",
            self.publisher.repository(),
            self.file,
        )
    }
    pub fn provider(&self) -> String {
        format!("jetclash-{}", self.id)
    }
    pub fn upstream_format(&self) -> &'static str {
        if self.publisher == Publisher::Loyalsoldier {
            "YAML"
        } else {
            "Text"
        }
    }
}

macro_rules! catalog {
    ($($id:literal => $publisher:ident, $behavior:ident, $file:literal;)+) => {
        pub static CATALOG: &[Source] = &[
            $(Source {
                id: $id, publisher: Publisher::$publisher,
                behavior: Behavior::$behavior, file: $file,
            },)+
        ];
    }
}

catalog! {
    "ads" => Meta, Domain, "category-ads-all.list";
    "reject" => Loyalsoldier, Domain, "reject.txt";
    "threats" => Hagezi, Domain, "tif.mini-onlydomains.txt";
    "private" => Loyalsoldier, Domain, "private.txt";
    "lan" => Loyalsoldier, Cidr, "lancidr.txt";
    "github" => Meta, Domain, "github.list";
    "gitlab" => Meta, Domain, "gitlab.list";
    "docker" => Meta, Domain, "docker.list";
    "openai" => Meta, Domain, "openai.list";
    "youtube" => Meta, Domain, "youtube.list";
    "netflix" => Meta, Domain, "netflix.list";
    "spotify" => Meta, Domain, "spotify.list";
    "disney" => Meta, Domain, "disney.list";
    "telegram" => Meta, Domain, "telegram.list";
    "telegram-ip" => Loyalsoldier, Cidr, "telegramcidr.txt";
    "apple" => Meta, Domain, "apple.list";
    "google" => Meta, Domain, "google.list";
    "applications" => Loyalsoldier, Process, "applications.txt";
    "direct" => Loyalsoldier, Domain, "direct.txt";
    "proxy" => Loyalsoldier, Domain, "proxy.txt";
    "gfw" => Loyalsoldier, Domain, "gfw.txt";
    "cn-ip" => Gaoyifan, Cidr, "china46.txt";
}

pub fn source(id: &str) -> Option<&'static Source> {
    CATALOG.iter().find(|item| item.id == id)
}
