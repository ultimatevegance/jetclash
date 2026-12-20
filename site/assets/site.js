(() => {
  const html = document.documentElement;
  const root = html.dataset.root;
  const language = document.querySelector("#language");
  const theme = document.querySelector("#theme");
  const save = input => {
    try { localStorage.setItem("jetclash." + input.id, input.value); } catch { /* private mode */ }
  };
  language.value = html.lang;
  document.querySelector(".language span").textContent = language.selectedOptions[0].textContent;
  language.onchange = () => {
    save(language);
    location.assign(`${root}${language.value}/${location.hash}`);
  };
  const system = matchMedia("(prefers-color-scheme: dark)");
  const image = document.querySelector(".frame img");
  const dialog = document.querySelector("dialog");
  const large = dialog.querySelector("img");
  const buttons = document.querySelectorAll("[data-shot]");
  function render() {
    const selected = document.querySelector('[data-shot][aria-pressed="true"]');
    const mode = theme.value === "system" ? (system.matches ? "dark" : "light") : theme.value;
    const lang = html.lang.startsWith("zh") ? "zh" : "en";
    image.src = `${root}assets/shots/${selected.dataset.shot}-${mode}-${lang}.webp`;
    image.alt = `JetClash · ${selected.textContent}`;
    if (dialog.open) {
      large.src = image.src;
      large.alt = image.alt;
    }
  }
  document.querySelector("picture source").remove();
  theme.value = html.dataset.theme;
  theme.onchange = () => {
    save(theme);
    html.dataset.theme = theme.value;
    render();
  };
  system.addEventListener("change", render);
  for (const button of buttons) {
    button.onclick = () => {
      for (const item of buttons) item.setAttribute("aria-pressed", item === button);
      render();
    };
  }
  document.querySelector(".show-impact").onclick = () => {
    const impact = document.querySelector('[data-shot="impact"]');
    impact.click();
    impact.focus({ preventScroll: true });
    document.querySelector(".preview").scrollIntoView({ block: "start" });
  };
  const frame = document.querySelector(".frame");
  frame.disabled = false;
  frame.onclick = () => {
    dialog.showModal();
    render();
    large.closest("div").scrollTo(0, 0);
  };
  dialog.onclick = event => {
    if (event.target === dialog) dialog.close();
  };
  window.addEventListener("pageshow", () => {
    language.value = html.lang;
    theme.value = html.dataset.theme;
    render();
  });
  render();
})();
