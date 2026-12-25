(() => {
  const html = document.documentElement;
  const languages = [...document.querySelectorAll("[hreflang]")]
    .map(link => link.hreflang).filter(code => code !== "x-default");
  const read = key => {
    try { return localStorage.getItem("jetclash." + key); } catch { return null; }
  };
  const match = tag => {
    const [code, ...parts] = tag.toLowerCase().split("-");
    if (code === "zh") {
      if (parts.includes("hans")) return "zh-CN";
      return parts.some(part => ["hant", "hk", "mo", "tw"].includes(part)) ? "zh-TW" : "zh-CN";
    }
    return languages.includes(code) ? code : null;
  };
  if (html.dataset.root === "./") {
    const saved = read("language");
    const code = languages.includes(saved) ? saved :
      (navigator.languages || [navigator.language]).map(match).find(Boolean) || "en";
    location.replace(`./${code}/${location.hash}`);
  }
  const theme = read("theme");
  html.dataset.theme = ["dark", "light"].includes(theme) ? theme : "system";
})();
