// The mobile navigation is a single modal surface. Every exit uses close(),
// including PJAX and a wider viewport, so focus, inert and scroll lock agree.
(() => {
  const btn = document.querySelector("[data-nav-toggle]");
  if (!btn) return;
  const dockBtn = document.querySelector("[data-nav-toggle-dock]");
  const menuLabel = btn.getAttribute("aria-label");
  const bar = btn.closest(".sidebar");
  const panel = bar.querySelector(".sidebar-panel");
  const backdrop = bar.querySelector("[data-nav-close]");
  const root = document.documentElement;
  const mobile = matchMedia("(max-width: 700px)");
  let savedScroll = 0;
  let blocked = [];
  let opener = btn;
  const syncExpanded = (expanded) => {
    btn.setAttribute("aria-expanded", String(expanded));
    if (dockBtn) dockBtn.setAttribute("aria-expanded", String(expanded));
  };
  const close = (restoreFocus = false) => {
    if (!bar.classList.contains("nav-open")) return;
    bar.classList.remove("nav-open");
    root.classList.remove("mobile-nav-open");
    root.style.removeProperty("--nav-scroll-top");
    bar.removeAttribute("role");
    bar.removeAttribute("aria-modal");
    bar.removeAttribute("aria-label");
    syncExpanded(false);
    btn.setAttribute("aria-label", menuLabel);
    if (dockBtn) dockBtn.setAttribute("aria-label", menuLabel);
    backdrop.hidden = true;
    blocked.forEach((el) => { el.inert = false; });
    blocked = [];
    window.scrollTo({ top: savedScroll, behavior: "instant" });
    if (restoreFocus && opener?.isConnected) opener.focus({ preventScroll: true });
    opener = btn;
  };
  const open = (trigger = btn) => {
    if (!mobile.matches) return;
    opener = trigger || btn;
    savedScroll = window.scrollY;
    root.style.setProperty("--nav-scroll-top", `-${savedScroll}px`);
    root.classList.add("mobile-nav-open");
    bar.classList.add("nav-open");
    bar.setAttribute("role", "dialog");
    bar.setAttribute("aria-modal", "true");
    bar.setAttribute("aria-label", bar.querySelector("nav").getAttribute("aria-label"));
    syncExpanded(true);
    btn.setAttribute("aria-label", backdrop.getAttribute("aria-label"));
    if (dockBtn) dockBtn.setAttribute("aria-label", backdrop.getAttribute("aria-label"));
    backdrop.hidden = false;
    blocked = [...document.querySelectorAll("main, .demo-banner, .skip-link, .to-top, .mob-dock")].filter((el) => !el.inert);
    blocked.forEach((el) => { el.inert = true; });
    panel.scrollTop = 0;
    const current = panel.querySelector('[aria-current="page"]');
    const active = current?.getClientRects().length ? current : panel.querySelector('[aria-current="location"], .has-location');
    (active || panel.querySelector("a")).focus({ preventScroll: true });
    document.activeElement.scrollIntoView({ block: "nearest" });
  };
  btn.addEventListener("click", () => bar.classList.contains("nav-open") ? close(true) : open(btn));
  if (dockBtn) dockBtn.addEventListener("click", () => bar.classList.contains("nav-open") ? close(true) : open(dockBtn));
  backdrop.addEventListener("click", () => close(true));
  bar.addEventListener("click", (e) => { if (e.target.closest("a[href]")) close(true); });
  document.addEventListener("huntdeck:close-nav", () => close(true));
  mobile.addEventListener("change", () => close());
  window.addEventListener("pagehide", () => close());
  document.addEventListener("keydown", (e) => {
    if (!bar.classList.contains("nav-open")) return;
    e.stopImmediatePropagation(); // page shortcuts must not act behind the panel
    if (e.key === "Escape") { e.preventDefault(); close(true); }
    if (e.key === "Tab") {
      const items = [...bar.querySelectorAll('a[href], button:not(:disabled)')]
        .filter((el) => el.tabIndex >= 0 && el.getClientRects().length);
      const index = items.indexOf(document.activeElement);
      const next = (index + (e.shiftKey ? -1 : 1) + items.length) % items.length;
      e.preventDefault();
      items[next].focus();
    }
  }, true);
  btn.hidden = false;
})();

// The sidebar's fold button: icons only, or icons and names; remembered
// (theme.js applies it before the page shows). Folded, each icon's name
// shows on hover.
(() => {
  const btn = document.querySelector("[data-side-toggle]");
  const root = document.documentElement;
  const wide = window.matchMedia("(min-width: 1101px)");
  const narrow = window.matchMedia("(max-width: 1100px) and (min-width: 701px)");
  const syncTitles = () => {
    const folded = (root.dataset.side === "min" && wide.matches) || narrow.matches;
    for (const a of document.querySelectorAll(".nav a")) {
      const label = a.querySelector(".label, .group-label");
      if (!label) continue;
      if (folded) {
        if (!a.title) {
          a.title = label.textContent.trim();
          a.dataset.autoTitle = "1";
        }
      } else if (a.dataset.autoTitle) {
        a.removeAttribute("title");
        delete a.dataset.autoTitle;
      }
    }
  };
  wide.addEventListener("change", syncTitles);
  narrow.addEventListener("change", syncTitles);
  if (!btn) {
    syncTitles();
    return;
  }
  const show = () => {
    const min = root.dataset.side === "min";
    btn.setAttribute("aria-pressed", String(min));
    btn.title = min ? t("Show the sidebar's names") : t("Fold the sidebar to its icons");
    btn.setAttribute("aria-label", min ? t("Unfold the sidebar") : t("Fold the sidebar"));
    syncTitles();
  };
  show();
  btn.addEventListener("click", () => {
    if (root.dataset.side === "min") delete root.dataset.side;
    else root.dataset.side = "min";
    try {
      if (root.dataset.side === "min") localStorage.setItem("huntdeck-side", "min");
      else localStorage.removeItem("huntdeck-side");
    } catch { /* storage blocked: folded for this page only */ }
    show();
  });
})();

// Navigation lives outside the PJAX swap. Reuse the current page's
// aria-current marker for both automatic expansion and scroll restoration.
(() => {
  const nav = document.getElementById("main-nav");
  if (!nav) return;
  const collections = nav.querySelector(".nav-collections");
  const folders = [];
  for (const heading of collections.querySelectorAll("[data-folder]")) {
    const links = [];
    const key = "huntdeck-nav-folder:" + heading.dataset.folder;
    for (let el = heading.nextElementSibling; el?.matches("a"); el = el.nextElementSibling) {
      el.id = "nav-" + heading.dataset.folder + "-" + links.length;
      links.push(el);
    }
    const control = document.createElement("button");
    control.type = "button";
    control.setAttribute("aria-controls", links.map(link => link.id).join(" "));
    const icon = nav.querySelector(".nav-group-toggle svg");
    control.append(heading.textContent.trim());
    if (icon) control.append(icon.cloneNode(true));
    heading.replaceChildren(control);
    const hasCurrent = () => links.some(link => link.hasAttribute("aria-current"));
    const apply = open => {
      control.setAttribute("aria-expanded", String(open));
      control.classList.toggle("has-location", !open && hasCurrent());
      links.forEach(link => link.classList.toggle("nav-hidden", !open));
    };
    let folded = false;
    try { folded = localStorage.getItem(key) === "closed"; } catch { /* page only */ }
    folders.push(() => apply(!folded || hasCurrent()));
    control.addEventListener("click", () => {
      folded = control.getAttribute("aria-expanded") === "true";
      apply(!folded);
      try {
        if (folded) localStorage.setItem(key, "closed");
        else localStorage.removeItem(key);
      } catch { /* page only */ }
    });
  }

  // Desktop shortcuts open beside their parent and never move siblings.
  // The phone drawer uses inline groups so every target stays on screen.
  const desktop = matchMedia("(min-width: 1101px)");
  const phone = matchMedia("(max-width: 700px)");
  const sections = [...nav.querySelectorAll("[data-nav-toggle-section]")].map(button => ({
    button, panel: document.getElementById(button.getAttribute("aria-controls"))
  }));
  function set({button, panel}, open) {
    button.setAttribute("aria-expanded", String(open));
    panel.hidden = !open;
    const parent = button.previousElementSibling;
    if (parent.getAttribute("aria-current") !== "page") {
      if (!open && panel.querySelector("a[aria-current=page]")) parent.setAttribute("aria-current", "location");
      else parent.removeAttribute("aria-current");
    }
    if (!open || !desktop.matches) return;
    const space = innerHeight - button.getBoundingClientRect().bottom;
    const limit = innerHeight - panel.offsetHeight - 14 - Math.max(0, nav.closest(".sidebar").getBoundingClientRect().top);
    panel.style.setProperty("--menu-bottom", Math.max(12, Math.min(space, limit)) + "px");
  }
  function dismiss(outside) {
    for (const section of sections) {
      if (section.panel.hidden || section.panel.contains(outside) || section.button.contains(outside)) continue;
      set(section, false);
    }
  }
  for (const section of sections) {
    const {button, panel} = section;
    button.addEventListener("click", event => {
      if (desktop.matches) dismiss(button);
      set(section, panel.hidden);
      if (!panel.hidden && event.detail === 0) panel.querySelector("a")?.focus();
    });
    button.addEventListener("keydown", event => {
      if (event.key !== "ArrowRight") return;
      event.preventDefault();
      if (desktop.matches) dismiss(button);
      set(section, true);
      panel.querySelector("a")?.focus();
    });
    panel.addEventListener("keydown", event => {
      if (!desktop.matches) return;
      if (event.key === "ArrowLeft") { set(section, false); button.focus(); return; }
      if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
      event.preventDefault();
      const links = [...panel.querySelectorAll("a")];
      const i = links.indexOf(document.activeElement) + (event.key === "ArrowDown" ? 1 : -1);
      links[(i + links.length) % links.length].focus();
    });
  }
  for (const type of ["click", "focusin"]) {
    document.addEventListener(type, event => { if (desktop.matches) dismiss(event.target); });
  }
  document.addEventListener("keydown", event => {
    if (!desktop.matches || event.key !== "Escape" || event.defaultPrevented) return;
    const open = sections.find(section => !section.panel.hidden);
    if (!open) return;
    event.preventDefault();
    set(open, false);
    open.button.focus();
  });
  document.querySelector("[data-side-toggle]")?.addEventListener("click", () => dismiss(null));
  const sync = () => {
    for (const apply of folders) apply();
    for (const section of sections) {
      set(section, phone.matches && !!section.panel.querySelector("[aria-current]"));
    }
    // Scroll only this container. Using scrollIntoView here would change
    // the document's position and interfere with in-page anchors.
    const row = collections.querySelector("a[aria-current]");
    if (row && collections.clientHeight) {
      const box = collections.getBoundingClientRect();
      const here = row.getBoundingClientRect();
      if (here.bottom > box.bottom) collections.scrollTop += here.bottom - box.bottom + 6;
      else if (here.top < box.top) collections.scrollTop += here.top - box.top - 6;
    }
  };
  window.HuntDeck.onMount(sync);
  desktop.addEventListener("change", sync);
  phone.addEventListener("change", sync);
  window.addEventListener("resize", () => {
    if (!desktop.matches) return;
    for (const section of sections) {
      if (!section.panel.hidden) set(section, true);
    }
  });
})();
