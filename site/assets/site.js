(() => {
  const html = document.documentElement;
  const root = html.dataset.root;
  const stats = document.querySelector("#stats");
  if (stats) {
    const total = stats.querySelector(".stats-total");
    const periods = stats.querySelector(".stats-switch");
    const updated = stats.querySelector("time");
    updated.textContent = new Intl.DateTimeFormat(html.lang, {
      year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"
    }).format(new Date(updated.dateTime));
    updated.dir = "auto";
    const numbers = new Intl.NumberFormat(html.lang);
    const percent = new Intl.NumberFormat(html.lang, { style: "percent", maximumFractionDigits: 1 });
    const displayPeriod = period => {
      const sum = Number(total.dataset[period]);
      total.textContent = numbers.format(sum);
      for (const row of stats.querySelectorAll("dd")) {
        const value = Number(row.dataset[period]);
        const share = sum ? value / sum : 0;
        row.querySelector(".stats-track span").style.width = (100 * share) + "%";
        row.querySelector("bdi").textContent = numbers.format(value);
        row.querySelector("small").textContent = percent.format(share);
      }
      for (const button of periods.querySelectorAll("button")) {
        button.setAttribute("aria-pressed", String(button.dataset.period === period));
      }
    };
    for (const button of periods.querySelectorAll("button")) {
      button.onclick = () => displayPeriod(button.dataset.period);
    }
    displayPeriod("all");
    periods.hidden = total.dataset.latest === "";
  }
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
  const picture = document.querySelector(".frame picture");
  const caption = document.querySelector(".shot-caption");
  const dialog = document.querySelector("dialog");
  const large = dialog.querySelector("img");
  const buttons = [...document.querySelectorAll("[data-shot]")];
  const lang = html.lang.startsWith("zh") ? "zh" : "en";
  const cache = new Map();
  const initialSource = picture.querySelector("source");
  if (initialSource) initialSource.remove();
  const initialImage = picture.querySelector("img");

  const currentMode = () =>
    theme.value === "system" ? (system.matches ? "dark" : "light") : theme.value;

  const shotUrl = (shot, mode) => `${root}assets/shots/${shot}-${mode}-${lang}.webp`;

  function ensureLayer(shot, mode) {
    const key = `${shot}-${mode}`;
    let img = cache.get(key);
    if (img) return img;
    const url = shotUrl(shot, mode);
    if (
      initialImage &&
      !initialImage.dataset.shotKey &&
      (initialImage.getAttribute("src") || "").endsWith(`${shot}-${mode}-${lang}.webp`)
    ) {
      img = initialImage;
    } else {
      img = document.createElement("img");
      img.width = 2384;
      img.height = 1542;
      img.decoding = "async";
      img.alt = "";
      img.src = url;
    }
    img.dataset.shotKey = key;
    cache.set(key, img);
    if (img.decode) img.decode().catch(() => {});
    return img;
  }

  function warmMode(mode) {
    for (const button of buttons) {
      const img = ensureLayer(button.dataset.shot, mode);
      if (img.parentNode !== picture) {
        img.className = "shot-layer";
        img.setAttribute("aria-hidden", "true");
        picture.append(img);
      }
    }
  }

  function render() {
    const selected = document.querySelector('[data-shot][aria-pressed="true"]') || buttons[0];
    const mode = currentMode();
    const active = ensureLayer(selected.dataset.shot, mode);
    const alt = `JetClash · ${selected.textContent}`;
    active.alt = alt;
    active.removeAttribute("aria-hidden");
    active.className = "shot-layer active";
    if (picture.firstElementChild !== active) {
      picture.prepend(active);
    }
    for (const child of picture.children) {
      if (child !== active) {
        child.className = "shot-layer";
        child.alt = "";
        child.setAttribute("aria-hidden", "true");
      }
    }
    if (caption && selected.dataset.caption) {
      caption.textContent = selected.dataset.caption;
    }
    if (dialog.open) {
      large.src = active.src;
      large.alt = alt;
    }
  }

  theme.value = html.dataset.theme;
  theme.onchange = () => {
    save(theme);
    html.dataset.theme = theme.value;
    render();
    warmMode(currentMode());
  };
  system.addEventListener("change", () => {
    render();
    warmMode(currentMode());
  });
  // Use stable fragments for links from release notes and language switches.
  function selectShot(button) {
    for (const item of buttons) item.setAttribute("aria-pressed", String(item === button));
    render();
  }
  function followShotLink() {
    const target = buttons.find(button => button.id === location.hash.slice(1));
    if (!target) return;
    selectShot(target);
    document.querySelector(".preview").scrollIntoView({ block: "start" });
  }
  for (const button of buttons) {
    button.id = button.dataset.shot;
    const prefetch = () => {
      const img = ensureLayer(button.dataset.shot, currentMode());
      if (img.parentNode !== picture) {
        img.className = "shot-layer";
        img.setAttribute("aria-hidden", "true");
        picture.append(img);
      }
    };
    button.addEventListener("pointerenter", prefetch, { passive: true });
    button.addEventListener("focus", prefetch, { passive: true });
    button.onclick = () => {
      selectShot(button);
      history.replaceState(null, "", "#" + button.id);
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
  window.addEventListener("hashchange", followShotLink);
  followShotLink();
  const scheduleWarm = () => warmMode(currentMode());
  const hero = picture.firstElementChild;
  if (hero && !hero.complete) {
    hero.addEventListener("load", scheduleWarm, { once: true });
    hero.addEventListener("error", scheduleWarm, { once: true });
  } else {
    queueMicrotask(scheduleWarm);
  }
})();
