// Progressive enhancements only: every page works without JavaScript.

// Cloudflare pre-clearance, for a copy whose API sits behind a Cloudflare
// challenge (the site key is on <html> as data-turnstile; a HuntDeck you
// run yourself has none, and then nothing below does anything): before the
// site's own pages reach /api/, they earn Cloudflare's clearance cookie
// from an invisible Turnstile widget, so the challenge lets them through.
// Cloudflare checks that cookie itself: nothing here verifies anything,
// and HuntDeck keeps no cookie or session of its own. Turnstile's script
// is fetched when a visitor first uses an API control, never on page load.
// clearance() gives the same promise to every caller, and rejects on error
// or timeout so the caller can say so as it would for any other failure.
const clearance = (() => {
  const api = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
  let script = null; // Turnstile's script, loaded once
  let got = null; // the clearance we have, or are earning
  const load = () => (script ||= new Promise((ok, bad) => {
    const el = document.createElement("script");
    el.src = api;
    el.async = true;
    el.addEventListener("load", () => ok());
    el.addEventListener("error", () => {
      script = null; // a blocked or failed load may be tried again
      el.remove();
      bad(new Error("the check didn't load"));
    });
    document.head.append(el);
  }));
  const render = (key) => new Promise((ok, bad) => {
    // Off screen rather than display:none, which the widget won't run in.
    const box = document.createElement("div");
    box.style.cssText = "position:fixed;left:-9999px;top:0;width:0;height:0;overflow:hidden";
    document.body.append(box);
    let id;
    const end = (f, v) => {
      clearTimeout(timer);
      setTimeout(() => {
        try { window.turnstile.remove(id); } catch { /* already gone */ }
        box.remove();
      });
      f(v);
    };
    const timer = setTimeout(() => end(bad, new Error("the check timed out")), 30000);
    id = window.turnstile.render(box, {
      sitekey: key,
      appearance: "interaction-only",
      callback: () => end(ok, undefined),
      "error-callback": () => end(bad, new Error("the check didn't pass")),
      "timeout-callback": () => end(bad, new Error("the check timed out")),
    });
  });
  return (again) => {
    const key = document.documentElement.dataset.turnstile;
    if (!key) return Promise.resolve();
    if (again) got = null; // the clearance expired: earn another
    return (got ||= load().then(() => render(key)).catch((e) => { got = null; throw e; }));
  };
})();

// apiFetch reads this HuntDeck's API, with clearance first where that's
// needed. A clearance that expired meanwhile comes back as 403 with
// Cloudflare's cf-mitigated header: earn another and send it once more.
function apiFetch(url, init) {
  return clearance().then(() => fetch(url, init)).then((res) => {
    if (res.status !== 403 || res.headers.get("cf-mitigated") !== "challenge") return res;
    return clearance(true).then(() => fetch(url, init));
  });
}

// Links to the API (a program's Burp, ZAP and Caido scope files,
// openapi.json) are ordinary navigations, so a challenge would arrive as
// the downloaded file: with pre-clearance on, the clearance is earned
// first and the link then does its own thing, keeping its filename. A
// click with a modifier, or one that couldn't be cleared, is left to the
// browser exactly as before.
document.addEventListener("click", (e) => {
  if (!document.documentElement.dataset.turnstile) return;
  const a = e.target.closest?.('a[href^="/api/"]');
  if (!a || "cleared" in a.dataset || e.defaultPrevented) return;
  if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  const go = () => {
    a.dataset.cleared = "1"; // this click passes straight through
    a.click();
    delete a.dataset.cleared;
  };
  clearance().then(go, go);
});

// Copy buttons: data-copy="#id" copies that element's text or value,
// data-copy-text the attribute's own value, data-copy-list="#id" the
// values of the list's checkboxes (only the ticked ones with data-checked),
// and data-copy-url what that address gives (a whole list's export).
(() => {
  const states = new WeakMap();
  const attribute = (el, name, value) => {
    if (value === null) el.removeAttribute(name);
    else el.setAttribute(name, value);
  };
  const restore = (btn, state) => {
    clearTimeout(state.timer);
    clearTimeout(state.deadline);
    state.label.replaceChildren(...state.nodes);
    btn.disabled = state.disabled;
    attribute(btn, "aria-label", state.ariaLabel);
    attribute(btn, "aria-busy", state.ariaBusy);
    attribute(btn, "aria-disabled", state.ariaDisabled);
    btn.classList.toggle("copied", state.copied);
    btn.classList.toggle("is-busy", state.isBusy);
    states.delete(btn);
  };

  // Remember the actual original nodes, not "Copying…" or a previous result.
  // Keeping their identity also preserves icons and any child listeners.
  const busyLabel = (btn) => {
    const previous = states.get(btn);
    if (previous) restore(btn, previous);
    const label = btn.querySelector(".label") || btn;
    const nodes = [...label.childNodes];
    const icons = nodes.filter((node) => node.nodeType === 1 && node.matches("svg"));
    const iconOnly = label === btn && icons.length > 0 && !btn.textContent.trim();
    const state = {
      label, nodes, pending: true, disabled: btn.disabled,
      ariaLabel: btn.getAttribute("aria-label"), ariaBusy: btn.getAttribute("aria-busy"),
      ariaDisabled: btn.getAttribute("aria-disabled"),
      copied: btn.classList.contains("copied"), isBusy: btn.classList.contains("is-busy"),
      render(say) {
        if (!iconOnly) label.replaceChildren(...icons, document.createTextNode(say));
        btn.setAttribute("aria-label", say);
      },
    };
    states.set(btn, state);
    state.render(t("Copying…"));
    btn.disabled = true;
    btn.setAttribute("aria-disabled", "true");
    btn.setAttribute("aria-busy", "true");
    btn.classList.add("is-busy");
    return state;
  };

  const copied = (btn, state, success) => {
    // A timeout or an earlier operation must never reset a newer click.
    if (states.get(btn) !== state || !state.pending) return;
    state.pending = false;
    clearTimeout(state.deadline);
    if (!btn.isConnected) { restore(btn, state); return; }
    btn.disabled = state.disabled;
    attribute(btn, "aria-busy", state.ariaBusy);
    attribute(btn, "aria-disabled", state.ariaDisabled);
    btn.classList.toggle("is-busy", state.isBusy);
    btn.classList.toggle("copied", success || state.copied);
    const say = success ? t("Copied") : t("Couldn't copy");
    state.render(say);
    window.hdToast?.(say); // the shared role=status also announces icon-only copies
    state.timer = setTimeout(() => {
      if (states.get(btn) === state) restore(btn, state);
    }, 1500);
  };

  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy], [data-copy-text], [data-copy-list], [data-copy-url]");
    if (!btn || btn.disabled || states.get(btn)?.pending) return;
    e.preventDefault();
    let text;
    if (!btn.dataset.copyUrl) {
      if (btn.dataset.copyText !== undefined) {
        text = btn.dataset.copyText;
      } else if (btn.dataset.copyList) {
        const sel = "input.pick" + ("checked" in btn.dataset ? ":checked" : "");
        text = [...document.querySelectorAll(btn.dataset.copyList + " " + sel)].filter(shown).map((i) => i.value).join("\n");
      } else {
        const el = document.querySelector(btn.dataset.copy);
        if (!el) return;
        text = "value" in el ? el.value : el.textContent;
      }
      if (!text.trim()) return;
    }
    const state = busyLabel(btn);
    const controller = new AbortController();
    state.deadline = setTimeout(() => { controller.abort(); copied(btn, state, false); }, 15000);
    try {
      let write;
      if (btn.dataset.copyUrl) {
        const got = apiFetch(btn.dataset.copyUrl, { headers: { Accept: "text/plain" }, signal: controller.signal })
          .then((r) => (r.ok ? r.text() : Promise.reject(new Error("HTTP " + r.status))))
          .then((value) => value.trim() + "\n");
        if (!secureClipboard()) {
          write = got.then(clip);
        } else if (window.ClipboardItem && typeof navigator.clipboard?.write === "function") {
          // Give Safari the promise during the original click's activation.
          // Handle its rejection even if the clipboard refuses the item before
          // reading it, otherwise a later HTTP failure becomes unhandled.
          const blob = got.then((value) => new Blob([value], { type: "text/plain" }));
          blob.catch(() => {});
          write = navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
        } else {
          write = got.then((value) => navigator.clipboard.writeText(value));
        }
      } else {
        write = clip(text.trim() + "\n");
      }
      Promise.resolve(write).then(() => copied(btn, state, true), () => copied(btn, state, false));
    } catch {
      controller.abort();
      copied(btn, state, false);
    }
  });
})();

// secureClipboard reports whether the Clipboard API is there: browsers
// give it only to secure pages (HTTPS, or localhost).
function secureClipboard() { return Boolean(navigator.clipboard && window.isSecureContext); }

// clip copies text: by the Clipboard API where there is one, else (plain
// HTTP to a LAN address or tailnet name) the older way, selected text and
// the copy command, which some browsers allow only straight after a click.
function clip(text) {
  if (secureClipboard()) return navigator.clipboard.writeText(text);
  const was = document.activeElement;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.readOnly = true;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  ta.remove();
  was?.focus?.();
  return ok ? Promise.resolve() : Promise.reject(new Error("the browser refused to copy"));
}

// shown reports whether an element is laid out (rows only wide screens show aren't).
function shown(el) { return el.offsetParent !== null; }

const mount = (fn) => (window.HuntDeck ? window.HuntDeck.onMount(fn) : fn(document, new AbortController().signal));

// Ticking targets shows the selection bar; data-select-all ticks them all.
const updateSel = (list, box) => {
  if (!list) return;
  const picks = [...list.querySelectorAll("input.pick")].filter(shown);
  if (box?.matches("[data-select-all]")) for (const p of picks) p.checked = box.checked;
  const n = picks.filter((p) => p.checked).length;
  const bar = list.querySelector("[data-selbar]");
  if (bar) {
    bar.hidden = n === 0;
    const count = bar.querySelector("[data-selcount]");
    if (count) count.textContent = t("%s selected", n);
  }
  const all = list.querySelector("[data-select-all]");
  if (all) {
    all.checked = n > 0 && n === picks.length;
    all.indeterminate = n > 0 && n < picks.length;
  }
  for (const btn of list.querySelectorAll("[data-need-selection]")) {
    if ("needSelection" in btn.dataset) btn.disabled = n === 0;
  }
};
document.addEventListener("change", (e) => {
  const box = e.target;
  if (!(box.matches("input.pick") || box.matches("[data-select-all]"))) return;
  updateSel(box.closest("section") || box.closest("form"), box);
});
document.addEventListener("toggle", (e) => {
  if (!e.target?.matches?.("details")) return;
  const list = e.target.closest("section") || e.target.closest("form");
  if (list && list.querySelector("[data-need-selection], [data-selbar], [data-select-all]")) updateSel(list);
}, true);
mount((_root) => {
  const lists = new Set();
  for (const el of document.querySelectorAll("[data-need-selection], [data-selbar], [data-select-all]")) {
    const list = el.closest("section") || el.closest("form");
    if (list) lists.add(list);
  }
  for (const list of lists) updateSel(list);
});

// Re-submit with the original button so its name, value and formaction survive
// confirmation, including buttons associated with a form from outside it.
document.addEventListener("submit", (e) => {
  const form = e.target;
  const button = e.submitter;
  const message = button?.dataset.confirm || form.dataset.confirm;
  if (!message || e.defaultPrevented || form.dataset.confirmed) return;
  e.preventDefault();
  askInPage(message, button?.textContent.trim(), button?.classList.contains("danger")).then((yes) => {
    if (!yes || !form.isConnected || (button && button.form !== form)) return;
    form.dataset.confirmed = "1";
    try {
      form.requestSubmit(button || undefined);
    } finally {
      delete form.dataset.confirmed;
    }
  });
});

function askInPage(message, action, destructive = false) {
  if (document.querySelector("dialog.ask[open]")) return Promise.resolve(false);
  return new Promise((resolve) => {
    const dlg = document.createElement("dialog");
    dlg.className = "vdialog ask";
    const p = document.createElement("p");
    p.id = "confirm-question";
    p.textContent = message;
    dlg.setAttribute("aria-labelledby", p.id);
    const yes = document.createElement("button");
    yes.className = destructive ? "button danger" : "button";
    yes.textContent = action || t("Yes, do it");
    const no = document.createElement("button");
    no.className = "button secondary";
    no.textContent = t("Cancel");
    no.autofocus = true;
    const row = document.createElement("div");
    row.className = "ask-actions";
    row.append(no, yes);
    dlg.append(p, row);
    yes.addEventListener("click", () => dlg.close("confirm"));
    no.addEventListener("click", () => dlg.close());
    dlg.addEventListener("close", () => {
      dlg.remove();
      resolve(dlg.returnValue === "confirm");
    }, {once: true});
    document.body.append(dlg);
    dlg.showModal();
  });
}

// Wait for the submit event to finish: JS-handled forms manage their own
// state, and native submissions still need the clicked button's value.
const pendingForms = new Map();
document.addEventListener("submit", (e) => {
  const form = e.target;
  if (pendingForms.has(form)) {
    e.preventDefault();
    return;
  }
  const btn = e.submitter;
  if (!(btn instanceof HTMLButtonElement) || form.hasAttribute("data-no-busy")) return;
  setTimeout(() => {
    if (e.defaultPrevented || btn.disabled || !form.isConnected) return;
    const content = [...btn.childNodes];
    if (form.dataset.busy && !form.hasAttribute("data-no-pending")) btn.textContent = form.dataset.busy;
    btn.disabled = true;
    btn.classList.add("is-busy");
    form.setAttribute("aria-busy", "true");
    let timer;
    const reset = () => {
      clearTimeout(timer);
      btn.replaceChildren(...content);
      btn.disabled = false;
      btn.classList.remove("is-busy");
      form.removeAttribute("aria-busy");
      pendingForms.delete(form);
    };
    pendingForms.set(form, reset);
    if (!form.hasAttribute("data-stay-busy")) timer = setTimeout(reset, 8000);
  }, 0);
});
window.addEventListener("pageshow", () => {
  for (const reset of pendingForms.values()) reset();
});

// Theme: the top bar's menu sets light or dark ("system" follows the
// system) and the palette; Settings' picker sets the palette too. Both are
// kept in this browser (theme.js applies them on later pages) and every
// control shows the current choice.
mount((_root, signal) => {
  const root = document.documentElement;
  const menu = document.querySelector("[data-theme-menu]");
  const settings = document.querySelector("[data-palettes]");
  const dark = window.matchMedia("(prefers-color-scheme: dark)");
  const names = { system: t("System default"), light: t("Light"), dark: t("Dark") };
  const mode = () => root.dataset.theme || "system";
  // A hover is a reversible preview. Only a radio change commits it.
  let selectedPalette = root.dataset.palette || "midnight";
  const paint = value => {
    if (value === "midnight") delete root.dataset.palette;
    else root.dataset.palette = value;
  };
  const restore = () => paint(selectedPalette);
  const save = (key, v) => { try { localStorage.setItem(key, v); } catch (e) { /* ignore */ } };
  const show = () => {
    for (const r of document.querySelectorAll('input[name="tm-mode"], input[name="display-mode"]')) r.checked = r.value === mode();
    for (const r of document.querySelectorAll('input[name="tm-palette"], input[data-palette-pick]')) r.checked = r.value === selectedPalette;
    if (!menu) return;
    const btn = menu.querySelector("[data-theme-toggle]");
    const scheme = mode() === "system" ? names.system + " · " + (dark.matches ? names.dark : names.light) : names[mode()];
    const pal = document.querySelector('input[name="tm-palette"]:checked');
    btn.title = t("Theme: %s", scheme + (pal ? ", " + pal.closest("label").querySelector(".tm-name").firstChild.textContent : ""));
    btn.setAttribute("aria-label", btn.title);
    for (const icon of btn.querySelectorAll("[data-icon]")) icon.toggleAttribute("hidden", icon.dataset.icon !== mode()); // SVG: an attribute, not .hidden
  };
  document.addEventListener("change", (e) => {
    const r = e.target;
    if (r.name === "tm-mode" || r.name === "display-mode") {
      restore();
      if (r.value === "system") delete root.dataset.theme; else root.dataset.theme = r.value;
      save("huntdeck-theme", r.value);
    } else if (r.name === "tm-palette" || r.matches("input[data-palette-pick]")) {
      selectedPalette = r.value;
      paint(selectedPalette);
      save("huntdeck-palette", r.value);
    } else return;
    show();
  }, { signal });
  dark.addEventListener("change", show, { signal });
  if (matchMedia("(hover: hover) and (pointer: fine)").matches) {
    let timer = 0;
    const endPreview = () => {
      clearTimeout(timer);
      restore();
    };
    for (const swatch of document.querySelectorAll(".tm-pals label, .palette[data-palette]")) {
      swatch.addEventListener("pointerenter", event => {
        if (event.pointerType !== "mouse") return;
        clearTimeout(timer);
        timer = setTimeout(() => paint(swatch.querySelector("input").value), 130);
      }, { signal });
      swatch.addEventListener("pointerleave", endPreview, { signal });
    }
    // Navigating or dismissing a popup can remove the hovered node
    // before its pointerleave fires.
    signal.addEventListener("abort", endPreview, { once: true });
    window.addEventListener("blur", endPreview, { signal });
    document.addEventListener("keydown", endPreview, { signal });
    document.addEventListener("change", endPreview, { signal });
    menu?.addEventListener("huntdeck:theme-close", endPreview, { signal });
  }
  if (settings) settings.hidden = false;
  if (menu) {
    const btn = menu.querySelector("[data-theme-toggle]");
    const pop = menu.querySelector(".tm-pop");
    const open = (on) => {
      if (!on) menu.dispatchEvent(new Event("huntdeck:theme-close"));
      pop.hidden = !on;
      btn.setAttribute("aria-expanded", String(on));
      if (on) (pop.querySelector("input:checked") || pop.querySelector("input")).focus();
    };
    btn.addEventListener("click", () => open(pop.hidden));
    document.addEventListener("click", (e) => { if (!pop.hidden && !menu.contains(e.target)) open(false); }, { signal });
    menu.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !pop.hidden) { open(false); btn.focus(); }
    });
    menu.addEventListener("focusout", (e) => { if (!pop.hidden && !menu.contains(e.relatedTarget) && e.relatedTarget) open(false); });
    menu.hidden = false;
  }
  show();
});

// A read-only copy shows the user's own pages as a tour: every form that
// would change something is switched off (the server refuses them anyway).
mount((root) => {
  if (document.documentElement.hasAttribute("data-read-only")) {
    for (const f of root.querySelectorAll('form[method="post" i]')) {
      if (f.action.endsWith("/api/v1/match")) continue; // only reads
      for (const el of f.elements) {
        el.disabled = true;
        el.title = t("Not available in this demo");
      }
    }
  }
});

// A read-only copy (a demo) is seen from anywhere, so its pages give times
// in UTC ("2026-11-05 14:00 UTC"): here they're put in the visitor's own
// zone, in text and tooltips alike. Without scripts they stay in UTC.
mount((root) => {
  if (document.documentElement.hasAttribute("data-read-only")) {
    const utc = /(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d) UTC\b/g;
    const pad = (n) => String(n).padStart(2, "0");
    const zone = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" });
    const local = (text) => text.replace(utc, (_, y, mo, d, h, mi) => {
      const t = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi));
      const name = zone.formatToParts(t).find((p) => p.type === "timeZoneName")?.value || "";
      return `${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())} ${pad(t.getHours())}:${pad(t.getMinutes())} ${name}`.trim();
    });
    for (const el of root.querySelectorAll('[title*=" UTC"]')) el.title = local(el.title);
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      if (n.nodeValue.includes(" UTC")) n.nodeValue = local(n.nodeValue);
    }
  }
});

// A CSV link (data-csv-cols="table") takes the columns its table shows, in
// their order (columns.js may have hidden or moved some): ?cols=.
document.addEventListener("click", (e) => {
  const a = e.target.closest("a[data-csv-cols]");
  const row = a && document.querySelector(`table[data-cols="${a.dataset.csvCols}"] tbody tr`);
  if (!row) return;
  const keys = [...row.cells].filter(shown).map((td) => (td.className.match(/\bc-([a-z0-9]+)/) || [])[1])
    .filter((k) => k && k !== "prog" && k !== "check");
  const u = new URL(a.href, location.href);
  u.searchParams.set("cols", keys.join(","));
  a.href = u.pathname + u.search;
});

// A phone's search box can't show the whole hint: it gets a short one.
mount((_root, signal) => {
  const box = document.getElementById("omni");
  if (!box) return;
  // The box you searched with shows the words, so they can be read, edited
  // and cleared from the same place on every page.
  if (!box.value) {
    const q = new URLSearchParams(location.search).get("q");
    if (q) box.value = q;
  }
  const long = box.placeholder;
  // Page actions, the sidebar and text size change the room for the hint
  // independently of the viewport. Keep the full accessible name.
  const fit = new ResizeObserver(([entry]) => {
    const em = entry.contentRect.width / parseFloat(getComputedStyle(box).fontSize);
    box.placeholder = em < 11 ? t("Search") : em < 25 ? t("Search, or paste a host") : long;
  });
  fit.observe(box);
  signal.addEventListener("abort", () => fit.disconnect(), { once: true });
  // Escape inside #omni clears typed text first; pressing it again blurs.
  box.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (box.value) {
      e.preventDefault();
      box.value = "";
    } else {
      box.blur();
    }
  });
});

// Account tabs can update the fragment without a full navigation. Read
// it at submission so the language switch returns to the same selection.
document.querySelector(".lang-switch")?.addEventListener("formdata", event => {
  const next = event.formData.get("next");
  if (next && location.hash) event.formData.set("next", next + location.hash);
});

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
    (panel.querySelector('[aria-current="page"]') || panel.querySelector("a")).focus({ preventScroll: true });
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

// A demo's banner hides for good in this browser (theme.js keeps it hidden).
(() => {
  const x = document.querySelector("[data-demo-banner-hide]");
  if (!x) return;
  x.addEventListener("click", () => {
    document.documentElement.dataset.demoBanner = "off";
    try { localStorage.setItem("huntdeck-demo-banner", "off"); } catch (e) { /* ignore */ }
  });
})();

// "/" focuses the top search bar, as on most hunting and code sites.
document.addEventListener("keydown", (e) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
  const t = e.target;
  if (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) return;
  const box = document.getElementById("omni");
  if (!box) return;
  e.preventDefault();
  box.focus();
  box.select();
});

// Charts: instant tooltips, "Oct 31 · $38,300". Chart points and bars
// (g.pt, g.bar) carry a <title>, which browsers show only after a delay:
// its text moves to data-tip and shows at once by the pointer. Trend and
// month charts (.tchart) carry their points in data-days instead ("x|y|tip"
// joined by ";", in viewBox units; "x0~x1|y|tip" for a flat stretch), with a line and dot marking the one
// nearest the pointer. Without scripts the titles show as before.
(() => {
  const tip = document.createElement("div");
  tip.className = "ctip";
  tip.hidden = true;
  document.body.append(tip);
  const show = (text, e) => {
    tip.textContent = text;
    tip.hidden = false;
    const pad = 12, w = tip.offsetWidth, h = tip.offsetHeight;
    let left = e.clientX + pad, top = e.clientY + pad;
    if (left + w > window.innerWidth - 4) left = e.clientX - pad - w;
    if (top + h > window.innerHeight - 4) top = e.clientY - pad - h;
    tip.style.left = Math.max(4, left) + "px";
    tip.style.top = Math.max(4, top) + "px";
  };
  const hide = () => { tip.hidden = true; };
  document.addEventListener("pointermove", (e) => {
    const g = e.target instanceof Element ? e.target.closest("svg [data-tip]") : null;
    if (g) show(g.dataset.tip, e);
    else if (!e.target.closest?.(".tchart[data-days]")) hide();
  });
  document.addEventListener("pointerleave", hide);

  const svgNS = "http://www.w3.org/2000/svg";
  mount((root, signal) => {
    signal.addEventListener("abort", hide, { once: true });
    for (const t of root.querySelectorAll("svg :is(g.pt, g.bar) > title")) {
      t.parentNode.dataset.tip = t.textContent;
      t.remove();
    }
    for (const chart of root.querySelectorAll(".tchart[data-days]")) {
      const svg = chart.querySelector("svg");
      // A stretch of days with one value is "x0~x1|y|tip": the mark follows
      // the pointer along it.
      const days = chart.dataset.days.split(";").map((p) => {
        const [x, y, text] = p.split("|");
        const [x0, x1 = x0] = x.split("~").map(Number);
        return { x0, x1, y: Number(y), text };
      });
      if (!svg || days.length < 1 || (days.length < 2 && days[0].x0 === days[0].x1) ||
        days.some((d) => Number.isNaN(d.x0) || Number.isNaN(d.x1))) continue;
      const off = (d, x) => (x < d.x0 ? d.x0 - x : x > d.x1 ? x - d.x1 : 0);
      chart.removeAttribute("title"); // the tooltip below replaces it
      const vb = svg.viewBox.baseVal;
      const vw = (vb && vb.width) || 100, vh = (vb && vb.height) || 30;
      // The chart is stretched to its cell, so the dot is an ellipse that
      // looks round once stretched; the line keeps its width (CSS).
      const mark = document.createElementNS(svgNS, "line");
      mark.setAttribute("class", "cmark");
      mark.setAttribute("y1", "0");
      mark.setAttribute("y2", String(vh));
      const dot = document.createElementNS(svgNS, "ellipse");
      dot.setAttribute("class", "cdot");
      const marks = [mark, dot];
      marks.forEach((m) => { m.style.display = "none"; svg.append(m); });
      chart.addEventListener("pointermove", (e) => {
        const box = svg.getBoundingClientRect();
        if (!box.width) return;
        const x = ((e.clientX - box.left) / box.width) * vw;
        let day = days[0];
        for (const d of days) if (off(d, x) < off(day, x)) day = d;
        const at = Math.min(Math.max(x, day.x0), day.x1);
        mark.setAttribute("x1", at);
        mark.setAttribute("x2", at);
        dot.setAttribute("cx", at);
        dot.setAttribute("cy", day.y);
        dot.setAttribute("rx", (3 * vw) / box.width);
        dot.setAttribute("ry", (3 * vh) / box.height);
        marks.forEach((m) => { m.style.display = ""; });
        show(day.text, e);
      });
      chart.addEventListener("pointerleave", () => {
        hide();
        marks.forEach((m) => { m.style.display = "none"; });
      });
    }
  });
})();

// The filter rail's Filters button (narrower screens) folds its groups
// away or shows them, and the choice stays for the next page (theme.js
// applies it before first paint).
mount((root, signal) => {
  for (const btn of root.querySelectorAll("[data-filters-toggle]")) {
    const docRoot = document.documentElement;
    const sync = () => btn.setAttribute("aria-expanded", String(docRoot.dataset.filters === "open"));
    sync();
    btn.addEventListener("click", () => {
      const open = docRoot.dataset.filters !== "open";
      if (open) docRoot.dataset.filters = "open";
      else delete docRoot.dataset.filters;
      try {
        if (open) localStorage.setItem("huntdeck-filters", "open");
        else localStorage.removeItem("huntdeck-filters");
      } catch (e) { /* storage blocked: for this page only */ }
      sync();
    });
    // Escape folds the rail away again, focus back on its button: the panel
    // sits at the top of the page, where a keyboard user starts.
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if (docRoot.dataset.filters !== "open") return;
      if (e.target.closest("input, textarea, select, [contenteditable]")) return;
      delete docRoot.dataset.filters;
      try { localStorage.removeItem("huntdeck-filters"); } catch (err) { /* storage blocked */ }
      sync();
      btn.focus();
    }, { signal });
  }
});

// Selects with data-autosubmit apply at once; their form's button is only
// needed without scripts.
mount((root) => {
  for (const sel of root.querySelectorAll("select[data-autosubmit]")) {
    const btn = sel.form.querySelector("[data-autosubmit-button]");
    if (btn) btn.hidden = true;
    sel.addEventListener("change", () => sel.form.requestSubmit());
  }
});

// Menus (details[data-menu]): a click outside or Escape closes them, and
// opening one closes the others.
(() => {
  const menus = () => document.querySelectorAll("details[data-menu][open]");
  document.addEventListener("click", (e) => {
    for (const m of menus()) if (!m.contains(e.target)) m.open = false;
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    for (const m of menus()) { m.open = false; m.querySelector("summary")?.focus(); }
  });
})();

// A menu (details.tb-menu's .menu) opening near the screen's edge, as on
// a phone where the buttons wrap, is moved sideways to stay on screen.
document.addEventListener("toggle", (e) => {
  const d = e.target;
  if (!(d instanceof HTMLDetailsElement) || !d.matches(".tb-menu")) return;
  const m = d.querySelector(":scope > .menu");
  if (!m) return;
  m.style.translate = "";
  if (!d.open) return;
  const r = m.getBoundingClientRect(), edge = 8, vw = document.documentElement.clientWidth;
  const shift = r.left < edge ? edge - r.left : r.right > vw - edge ? vw - edge - r.right : 0;
  if (shift) m.style.translate = `${Math.round(shift)}px 0`;
}, true);

// Filter boxes preview loaded rows while typing. Scope exports and navigation
// use the same current query immediately; Enter searches the complete scope.
mount((root) => {
  for (const input of root.querySelectorAll("input[data-filter-rows]")) {
    const table = document.querySelector(input.dataset.filterRows);
    const scope = input.closest("[data-scope-filter]");
    // An empty server-rendered result has no table, but its copy/download
    // actions must still follow a newly typed or cleared query.
    if (!table && !scope) continue;
    const rows = table ? [...table.tBodies].flatMap((b) => [...b.rows]) : [];
    if (scope) {
      // These links change a separate facet, so keep the live query when
      // following them; the explicit Clear link intentionally stays untouched.
      for (const link of scope.querySelectorAll(".scope-bar .seg a, .chipbar a, .more-rows a")) {
        link.dataset.scopeQueryLink = "";
      }
    }
    // Hiding rows silently made a filter that matches nothing look like an
    // empty list: say how many are left, and let a screen reader hear it.
    let status = input.parentElement && input.parentElement.querySelector(".filter-count");
    if (!status) {
      status = document.createElement("span");
      status.className = "filter-count muted small";
      status.setAttribute("role", "status");
      status.setAttribute("aria-live", "polite");
      input.insertAdjacentElement("afterend", status);
    }
    input.addEventListener("input", () => {
      const query = input.value.trim();
      const q = query.toLowerCase();
      if (scope) {
        for (const control of scope.querySelectorAll("[data-scope-query-link]")) {
          const attr = control.hasAttribute("data-copy-url") ? "data-copy-url" : "href";
          const url = new URL(control.getAttribute(attr), location.href);
          if (query) url.searchParams.set("q", query);
          else url.searchParams.delete("q");
          control.setAttribute(attr, url.pathname + url.search + url.hash);
        }
        // Preparing a program handoff is a separate selection, but returning
        // from its preview must keep the search the reader just typed.
        for (const control of scope.querySelectorAll("[data-scope-return-link]")) {
          const url = new URL(control.getAttribute("href"), location.href);
          const back = new URL(url.searchParams.get("from") || location.href, location.href);
          if (back.origin !== location.origin || back.pathname !== location.pathname) continue;
          if (query) back.searchParams.set("q", query);
          else back.searchParams.delete("q");
          url.searchParams.set("from", back.pathname + back.search + back.hash);
          control.setAttribute("href", url.pathname + url.search + url.hash);
        }
      }
      let shown = 0;
      for (const tr of rows) {
        // Match the server's identifier/notes predicate, not translated
        // column labels, date badges or the "bounty" chip decorating a row.
        const fields = scope ? [tr.dataset.scopeIdentifier || "", tr.dataset.scopeInstruction || ""] : [tr.textContent];
        tr.hidden = q !== "" && !fields.some((text) => text.toLowerCase().includes(q));
        if (!tr.hidden) shown++;
      }
      status.textContent = q === "" ? "" : t("%d of %d shown", shown, rows.length);
    });
  }
});

// Contents lists (data-toc): the link to the section being read is marked
// as it scrolls by.
mount((root, signal) => {
  for (const toc of root.querySelectorAll("[data-toc]")) {
    const links = [...toc.querySelectorAll('a[href^="#"]')];
    const targets = links.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1)))).filter(Boolean);
    if (!targets.length) continue;
    // A hidden section (the API page filters them) reports a zero rect, which
    // would make it look like the section at the top of the page.
    const shown = (el) => el.getClientRects().length > 0 && !el.hidden;
    const mark = () => {
      const line = 96; // just under the top bar
      const live = targets.filter(shown);
      if (!live.length) return;
      let current = live[0];
      for (const t of live) if (t.getBoundingClientRect().top <= line) current = t;
      for (const a of links) {
        const on = a.hash.slice(1) === current.id;
        a.classList.toggle("on", on);
        if (on && toc.scrollHeight > toc.clientHeight) {
          const r = a.getBoundingClientRect(), box = toc.getBoundingClientRect();
          if (r.top < box.top || r.bottom > box.bottom) toc.scrollTop += r.top - box.top - box.height / 3;
        }
      }
    };
    let queued = false;
    window.addEventListener("scroll", () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => { queued = false; mark(); });
    }, { passive: true, signal });
    mark();
  }
});

// Rows with data-href open it when clicked anywhere other than a link,
// button or field of their own, so a list's whole row is the target while
// tooltips and the row's other links keep working (as does a data-norow
// cell, such as a checkbox's). A middle, Ctrl or Cmd
// click opens a new tab, as a link would; data-ext rows (another site) always
// do, without sending this page as the referrer. Selecting text doesn't
// count as a click.
function rowLink(e) {
  if (document.documentElement.dataset.longpress) return; // the click after a hold
  const row = e.target.closest("tr[data-href], .nrow[data-href]");
  if (!row || e.target.closest("a, button, input, select, textarea, summary, label, [data-norow]")) return;
  if (row.closest(".board.editing")) return; // arranging the hunt board
  if (e.type === "click" && e.button !== 0) return;
  if (e.type === "auxclick" && e.button !== 1) return;
  if (String(getSelection())) return;
  const url = row.dataset.href;
  if ("ext" in row.dataset || e.type === "auxclick" || e.ctrlKey || e.metaKey) {
    window.open(url, "_blank", "noopener,noreferrer");
  } else if (window.HuntDeck) {
    window.HuntDeck.navigate(url);
  } else {
    location.href = url;
  }
}
document.addEventListener("click", rowLink);
document.addEventListener("auxclick", rowLink);

// Live panels (data-live-refresh="seconds"), such as the poll history
// while a poll runs: the panel is read again from the page every so often
// while the tab is visible, until nothing in it is running.
mount((root, signal) => {
  for (const panel of root.querySelectorAll("[data-live-refresh]")) {
    const every = Math.max(5, Number(panel.dataset.liveRefresh) || 10) * 1000;
    let current = panel;
    let timer = 0;
    const tick = async () => {
      if (signal.aborted) return;
      if (document.hidden) { timer = setTimeout(tick, every); return; }
      try {
        const res = await fetch(location.href, { headers: { Accept: "text/html" }, cache: "no-store", signal });
        if (signal.aborted) return;
        if (!res.ok) { timer = setTimeout(tick, every * 3); return; }
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        const next = current.id && doc.getElementById(current.id);
        if (!next || !current.isConnected) return;
        if (current.id === "history") {
          // Keep schedule inputs and unsubmitted edits in place during a poll.
          for (const row of root.querySelectorAll(".sched-row")) {
            const fresh = doc.getElementById(row.getAttribute("aria-labelledby"))?.closest(".sched-row");
            if (!fresh) continue;
            row.dataset.planState = fresh.dataset.planState;
            row.querySelector("[data-schedule-connection]")?.replaceWith(fresh.querySelector("[data-schedule-connection]"));
            row.querySelector(".plan-latest")?.replaceWith(fresh.querySelector(".plan-latest"));
            const times = fresh.querySelectorAll(".sched-time");
            row.querySelectorAll(".sched-time").forEach((el, i) => {
              if (times[i]) el.replaceWith(times[i]);
            });
          }
          const timeline = doc.querySelector(".plan-timeline");
          if (timeline) root.querySelector(".plan-timeline")?.replaceWith(timeline);
          root.dispatchEvent(new Event("huntdeck:schedule-refresh"));
        }
        current.replaceWith(next);
        current = next;
        if (next.hasAttribute("data-live-refresh")) timer = setTimeout(tick, every);
      } catch {
        if (!signal.aborted) timer = setTimeout(tick, every * 3);
      }
    };
    timer = setTimeout(tick, every);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
  }
});

// A short status line for things that leave no trace on the page: copying,
// or a download starting. Screen readers hear it too (role=status).
(() => {
  let el, timer;
  window.hdToast = (msg) => {
    if (!el) {
      el = document.createElement("div");
      el.className = "toast";
      el.setAttribute("role", "status");
      el.setAttribute("aria-live", "polite");
      document.body.append(el);
    }
    el.textContent = msg;
    el.classList.add("on");
    clearTimeout(timer);
    timer = setTimeout(() => el.classList.remove("on"), 2400);
  };
  document.addEventListener("click", (e) => {
    const a = e.target.closest("a[data-export]");
    if (!a) return;
    hdToast(t("Download started"));
  });
})();
// Forms say what's wrong where it's wrong: a message under the field, in
// the page's language, focus on the first one; and a submit that passes
// marks its button busy so a double click can't post twice.
(() => {
  const message = (field) => {
    if (field.validity.valueMissing) return t("This field is required.");
    if (field.validity.typeMismatch) return t("That doesn't look like a valid value.");
    if (field.validity.patternMismatch) return t("Check the format of this value.");
    if (field.validity.rangeUnderflow || field.validity.rangeOverflow) return t("This value is out of range.");
    return t("Check this value.");
  };
  const show = (field) => {
    field.setAttribute("aria-invalid", "true");
    let note = field.parentElement.querySelector(".field-error");
    if (!note) {
      note = document.createElement("p");
      note.className = "field-error";
      note.setAttribute("role", "alert");
      field.insertAdjacentElement("afterend", note);
    }
    note.textContent = message(field);
  };
  const clear = (field) => {
    field.removeAttribute("aria-invalid");
    const note = field.parentElement?.querySelector(".field-error");
    if (note) note.remove();
  };
  document.addEventListener("invalid", (e) => show(e.target), true);
  document.addEventListener("input", (e) => {
    if (e.target.willValidate && e.target.checkValidity()) clear(e.target);
  }, true);
})();

// The Programs list's selection bar: ignore the ticked programs in one go.
(() => {
  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-ignore-selected]");
    if (!btn) return;
    const table = document.querySelector("#programs-list");
    const refs = table ? [...table.querySelectorAll("input.pick:checked")].map((i) => i.value) : [];
    if (!refs.length) return;
    const to = btn.dataset.ignoreTo || "1";
    const ask = to === "1"
      ? t("Ignore %s programs? They leave the lists, picks and alerts; their pages stay.", refs.length)
      : t("Unignore %s programs? They come back to the lists, picks and alerts.", refs.length);
    const send = () => {
      const form = document.createElement("form");
      form.method = "post";
      form.action = "/programs/ignore";
      const add = (name, value) => {
        const i = document.createElement("input");
        i.type = "hidden";
        i.name = name;
        i.value = value;
        form.append(i);
      };
      for (const ref of refs) add("p", ref);
      add("ignored", to);
      add("back", location.pathname + location.search);
      document.body.append(form);
      form.requestSubmit();
    };
    // The question goes in the page: a suppressed window.confirm would make
    // this button do nothing at all.
    askInPage(ask).then((yes) => {
      if (yes) send();
    });
  });
})();

// A finger's way into a list's selection: press and hold a row to tick it,
// since the box itself is small on a phone. A press that moves is a scroll
// and is left alone, and the click that follows the hold doesn't open the row.
(() => {
  if (!matchMedia("(pointer: coarse)").matches) return;
  let timer = null;
  let start = null;
  document.addEventListener("pointerdown", (e) => {
    if (e.pointerType === "mouse") return;
    const row = e.target.closest("tr[data-href]");
    const box = row && row.querySelector("input.pick");
    if (!box) return;
    start = [e.clientX, e.clientY];
    timer = setTimeout(() => {
      timer = null;
      box.checked = !box.checked;
      box.dispatchEvent(new Event("change", { bubbles: true }));
      row.classList.add("longpress");
      setTimeout(() => row.classList.remove("longpress"), 260);
      document.documentElement.dataset.longpress = "1";
      setTimeout(() => delete document.documentElement.dataset.longpress, 700);
      if (navigator.vibrate) navigator.vibrate(12);
    }, 480);
  });
  document.addEventListener("pointermove", (e) => {
    if (!timer || !start) return;
    if (Math.abs(e.clientX - start[0]) > 8 || Math.abs(e.clientY - start[1]) > 8) {
      clearTimeout(timer);
      timer = null;
    }
  });
  const stop = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    start = null;
  };
  document.addEventListener("pointerup", stop);
  document.addEventListener("pointercancel", stop);
  document.addEventListener("contextmenu", (e) => {
    if (e.target.closest("tr[data-href] input.pick")) e.preventDefault();
  });
  // The click a finger sends when it lifts would open the row (or a link in
  // it): right after a hold it does nothing.
  document.addEventListener("click", (e) => {
    if (!document.documentElement.dataset.longpress) return;
    e.preventDefault();
    e.stopPropagation();
  }, true);
})();
// Back to the top: shown once a long page has been scrolled a screenful,
// and smooth unless the system asks for less motion.
(() => {
  const btn = document.querySelector("[data-to-top]");
  if (!btn) return;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const sync = () => { btn.hidden = window.scrollY < 700; };
  sync();
  addEventListener("scroll", sync, { passive: true });
  btn.addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: reduced.matches ? "auto" : "smooth" });
    const main = document.getElementById("main");
    if (main) main.focus({ preventScroll: true });
  });
})();

// Relative times are painted once by the server. Tick them, so a page left
// open does not keep saying "5m ago" an hour later, and keep the 7-day fresh
// highlight honest as it expires.
(() => {
  const say = (s) => {
    if (s < 60) return t("just now");
    const m = Math.floor(s / 60);
    if (m < 60) return t("%dm ago", m);
    const h = Math.floor(m / 60);
    if (h < 48) return t("%dh ago", h);
    return t("%dd ago", Math.floor(h / 24));
  };
  const tick = () => {
    const now = Date.now();
    for (const el of document.querySelectorAll("[data-at]")) {
      const when = Date.parse(el.dataset.at);
      if (Number.isNaN(when)) continue;
      const text = say((now - when) / 1000);
      // data-ago is the opt-in for rewriting the text: a feed row shows the
      // date there and only wants its 7-day mark kept honest.
      // data-ago marks what may be rewritten: on the element itself, or on its
      // .when child (the board's "last checked" spans mark the child).
      const child = el.querySelector(".when");
      const relative = el.hasAttribute("data-ago") || (child !== null && child.hasAttribute("data-ago"));
      const cell = el.matches(".when") ? el : el.querySelector(".when") ||
        (el.childElementCount === 0 ? el : null);
      if (cell) {
        if (relative) cell.textContent = text;
        cell.classList.toggle("fresh", now - when < 7 * 86400000);
      }
    }
  };
  mount(tick);
  setInterval(tick, 30000);
})();

// Watch /api/v1/status while the page is visible with a single poll: update
// the in-flight poll pill and surface the reload hint when a newer poll
// finishes after this page loaded.
(() => {
  if (!document.querySelector("[data-poll-watch], [data-reload-hint]")) return;
  let baseline = null;
  let completions = null;
  const newest = (d) => {
    let t = 0;
    for (const p of d.last_polls || []) {
      if (!p.finished_at) continue;
      const at = Date.parse(p.finished_at);
      if (at > t) t = at;
    }
    return t;
  };
  const check = async () => {
    const pill = document.querySelector("[data-poll-watch]");
    const hint = document.querySelector("[data-reload-hint]");
    if (!pill && !hint) return;
    try {
      const res = await fetch("/api/v1/status", { headers: { Accept: "application/json" } });
      if (!res.ok) {
        window.hdConn?.fail();
        return;
      }
      window.hdConn?.ok();
      const d = await res.json();
      // Reuse the visible page's status request. Keep each mode separate:
      // two platforms can finish in the same second, or between checks.
      if (pill?.isConnected && document.querySelector(".account-status")) {
        const seen = completions || new Map();
        let changed = false;
        for (const p of d.last_polls || []) {
          if (!p.finished_at) continue;
          const key = p.platform + "/" + p.mode;
          const value = p.started_at + "/" + p.finished_at + "/" + p.status;
          if (seen.get(key) !== value) changed = true;
          seen.set(key, value);
        }
        if (completions && changed) document.dispatchEvent(new Event("huntdeck:poll-finished"));
        completions = seen;
      }
      if (pill) {
        const running = (d.last_polls || []).some((p) => p.started_at && !p.finished_at);
        pill.hidden = !running;
      }
      if (hint) {
        const t = newest(d);
        if (t) {
          if (baseline === null) {
            baseline = t;
          } else {
            // Half a minute of slack: the page's own poll may be the one that
            // produced what it is showing.
            hint.hidden = !(t > baseline + 30000);
          }
        }
      }
    } catch {
      if (pill) window.hdConn?.fail();
    }
  };
  mount(() => { completions = null; check(); });
  setInterval(() => { if (!document.hidden) check(); }, document.querySelector("[data-poll-watch]") ? 15000 : 30000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) check(); });
})();

// The filter rail scrolls on its own on wide screens. Clicking a chip reloads the
// page, which used to put the rail back at the top and hide the chip you just
// set; keep where it was, and on a first visit bring the active chips into view.
mount((root) => {
  const rail = root.querySelector(".plist > .facets");
  if (!rail) return;
  const key = "huntdeck-rail:" + location.pathname;
  let saved = null;
  try { saved = sessionStorage.getItem(key); } catch { /* private mode */ }
  if (saved !== null) {
    rail.scrollTop = Number(saved);
  } else {
    const on = rail.querySelectorAll(".fgroups .fc.on");
    const last = on.length ? on[on.length - 1] : null;
    if (last) last.scrollIntoView({ block: "nearest" });
  }
  rail.addEventListener("scroll", () => {
    try { sessionStorage.setItem(key, String(rail.scrollTop)); } catch { /* private mode */ }
  }, { passive: true });
});

// The deliveries list shows a queue: it fills and empties while the page is
// open. Re-fetch it quietly every half minute and swap the table only when it
// changed, so a waiting row turns into "sent" without a reload.
mount((root, signal) => {
  const box = root.querySelector("#deliveries[data-refresh]");
  if (!box) return;
  const every = Number(box.dataset.refresh || 30) * 1000;
  const swap = async () => {
    if (document.hidden || signal.aborted) return;
    try {
      const res = await fetch(location.href, { credentials: "same-origin", signal });
      if (!res.ok || signal.aborted) return;
      const html = await res.text();
      if (signal.aborted || !box.isConnected) return;
      const fresh = new DOMParser().parseFromString(html, "text/html").querySelector("#deliveries");
      if (fresh && fresh.innerHTML !== box.innerHTML) box.innerHTML = fresh.innerHTML;
    } catch {
      /* offline or signed out: try again next time */
    }
  };
  const iv = setInterval(swap, every);
  signal.addEventListener("abort", () => clearInterval(iv), { once: true });
});

// The API page lists every endpoint: 40 of them is a scroll, 80 is a search
// problem. The box narrows the nav and the sections together, and says how many
// are left.
mount((root, signal) => {
  const box = root.querySelector("input[data-filter-api]");
  if (!box) return;
  const nav = box.closest(".apinav");
  const directory = nav.querySelector("details");
  const compact = matchMedia("(max-width: 900px)");
  const fitDirectory = () => { directory.open = !compact.matches; };
  fitDirectory();
  compact.addEventListener("change", fitDirectory, { signal });
  const count = nav.querySelector(".filter-count");
  const links = [...nav.querySelectorAll('a[href^="#"]:not(.an-top)')];
  const groups = [...nav.querySelectorAll(".an-g")];
  const sections = [...root.querySelectorAll(".eps > section[id], .eps > h2.apigroup")];
  const apply = () => {
    const q = box.value.trim().toLowerCase();
    let shown = 0;
    for (const a of links) {
      const id = a.getAttribute("href").slice(1);
      const sec = document.getElementById(id);
      const hit = q === "" || a.textContent.toLowerCase().includes(q) || (sec && sec.textContent.toLowerCase().includes(q));
      a.hidden = !hit;
      if (sec && sec.classList.contains("ep")) sec.hidden = !hit;
      if (hit) shown++;
    }
    for (const g of groups) {
      let any = false;
      for (let n = g.nextElementSibling; n && !n.classList.contains("an-g"); n = n.nextElementSibling) {
        if (n.tagName === "A" && !n.hidden) any = true;
      }
      g.hidden = !any;
    }
    for (const s of sections) {
      if (s.tagName !== "H2") continue;
      let any = false;
      for (let n = s.nextElementSibling; n && !n.classList.contains("apigroup"); n = n.nextElementSibling) {
        if (n.classList.contains("ep") && !n.hidden) any = true;
      }
      s.hidden = !any;
    }
    if (q === "") {
      count.hidden = true;
      count.textContent = "";
      return;
    }
    count.hidden = false;
    count.textContent = t("%d of %d endpoints", shown, links.length);
  };
  box.addEventListener("input", apply);
});

// A page that refreshes itself (the board's reload pill, the deliveries list,
// the relative times) is confusing when the network is gone: everything quietly
// stops. Say so, and say when it is back.
(() => {
  if (!("onLine" in navigator)) return;
  const bar = document.createElement("div");
  bar.className = "offline-bar";
  bar.setAttribute("role", "status");
  bar.setAttribute("aria-live", "polite");
  bar.hidden = true;
  bar.textContent = t("You are offline: this page cannot refresh until the connection is back.");
  document.body.append(bar);
  const sync = () => { bar.hidden = navigator.onLine; };
  addEventListener("online", sync);
  addEventListener("offline", sync);
  sync();
})();

// Background checks (the poll pill, the reload hint, the deliveries list) fail
// silently when the instance is restarting or unreachable: the page looks fine
// and simply stops updating. Two failures in a row raise the same bar the
// offline notice uses; one success clears it.
(() => {
  let misses = 0;
  const bar = () => document.querySelector(".offline-bar");
  const show = (text) => {
    const b = bar();
    if (!b) return;
    b.textContent = text;
    b.hidden = false;
  };
  const clear = () => {
    const b = bar();
    if (!b) return;
    b.textContent = t("You are offline: this page cannot refresh until the connection is back.");
    b.hidden = navigator.onLine;
  };
  window.hdConn = {
    ok() {
      misses = 0;
      clear();
    },
    fail() {
      misses++;
      if (misses < 2) return;
      show(t("Cannot reach HuntDeck: the last few checks failed. Is it restarting?"));
    },
  };
})();

// Settings › Display: the text size, kept in this browser and applied to the
// shell (--fs-zoom), so every page scales without a second set of breakpoints.
mount((root) => {
	const group = root.querySelector("[data-fs-group]");
	if (!group) return;
	const steps = ["sm", "md", "lg", "xl"];
	const apply = (v) => {
		if (v === "md") delete document.documentElement.dataset.fs;
		else document.documentElement.dataset.fs = v;
		for (const b of group.querySelectorAll("button")) {
			b.setAttribute("aria-checked", b.dataset.fs === v ? "true" : "false");
		}
	};
	apply(localStorage.getItem("huntdeck-fs") || "md");
	group.addEventListener("click", (e) => {
		const b = e.target.closest("button[data-fs]");
		if (!b || !steps.includes(b.dataset.fs)) return;
		localStorage.setItem("huntdeck-fs", b.dataset.fs);
		apply(b.dataset.fs);
	});
});


// A title is readable by a mouse and mostly invisible to a keyboard: focus a
// button and the hint never appears. This shows the same text under whatever
// takes focus, clamped to the window, and hides it again on blur, scroll or
// Escape. The title stays where it is, so screen readers keep reading it.
(() => {
	let tip = null;
	let owner = null;
	const hide = () => {
		if (tip) tip.remove();
		tip = null;
		owner = null;
	};
	const show = (el) => {
		const text = el.getAttribute("title");
		if (!text) return;
		hide();
		tip = document.createElement("div");
		tip.className = "focus-tip";
		tip.setAttribute("role", "tooltip");
		tip.textContent = text;
		document.body.append(tip);
		owner = el;
		const r = el.getBoundingClientRect();
		const w = tip.offsetWidth;
		const left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8);
		let top = r.bottom + 8;
		if (top + tip.offsetHeight > innerHeight - 8) top = Math.max(8, r.top - tip.offsetHeight - 8);
		tip.style.left = left + "px";
		tip.style.top = top + "px";
	};
	document.addEventListener("focusin", (e) => {
		const el = e.target;
		if (el instanceof Element && el.matches("[data-info-tip]")) { hide(); return; }
		if (el instanceof Element && el.hasAttribute("title")) show(el);
		else hide();
	});
	document.addEventListener("focusout", hide);
	document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
	addEventListener("scroll", hide, { passive: true });
})();

// On-demand info tooltips (.info-tip): pointer hover, keyboard focus, or tap
// to pin open; Escape, scroll, resize or clicking outside closes cleanly.
(() => {
	let seq = 0;
	let open = null;
	let closeTimer = 0;
	const cancelClose = () => { if (closeTimer) { clearTimeout(closeTimer); closeTimer = 0; } };
	const close = (returnFocus) => {
		cancelClose();
		if (!open) return;
		const { btn, pop } = open;
		open = null;
		pop.hidden = true;
		btn.setAttribute("aria-expanded", "false");
		btn.removeAttribute("aria-describedby");
		if (returnFocus && btn.isConnected) btn.focus();
	};
	const position = (btn, pop) => {
		const r = btn.getBoundingClientRect();
		const w = pop.offsetWidth;
		const h = pop.offsetHeight;
		const left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8);
		let top = r.bottom + 8;
		if (top + h > innerHeight - 8) top = Math.max(8, r.top - h - 8);
		pop.style.left = left + "px";
		pop.style.top = top + "px";
	};
	const show = (btn, pinned) => {
		const wrap = btn.closest(".info-tip");
		const pop = wrap?.querySelector(".info-tip-pop");
		if (!pop) return;
		cancelClose();
		if (open && open.btn === btn) {
			if (pinned) open.pinned = true;
			position(btn, pop);
			return;
		}
		close(false);
		if (!pop.id) pop.id = "itip-" + (++seq);
		if (btn.hasAttribute("title")) btn.removeAttribute("title");
		btn.setAttribute("aria-describedby", pop.id);
		btn.setAttribute("aria-expanded", "true");
		pop.hidden = false;
		open = { btn, pop, wrap, pinned: !!pinned };
		position(btn, pop);
	};
	document.addEventListener("pointerenter", (e) => {
		if (e.pointerType === "touch") return;
		const btn = e.target instanceof Element ? e.target.closest("[data-info-tip]") : null;
		if (btn) show(btn, false);
	}, true);
	document.addEventListener("pointerleave", (e) => {
		if (e.pointerType === "touch" || !open || open.pinned) return;
		const t = e.target instanceof Element ? e.target : null;
		if (t && open.wrap.contains(t)) {
			const rel = e.relatedTarget instanceof Element ? e.relatedTarget : null;
			if (rel && open.wrap.contains(rel)) return;
			cancelClose();
			closeTimer = setTimeout(() => close(false), 120);
		}
	}, true);
	document.addEventListener("click", (e) => {
		const btn = e.target instanceof Element ? e.target.closest("[data-info-tip]") : null;
		if (btn) {
			e.preventDefault();
			e.stopPropagation();
			if (open && open.btn === btn && open.pinned) close(false);
			else show(btn, true);
			return;
		}
		if (open && !(e.target instanceof Element && open.wrap.contains(e.target))) close(false);
	});
	document.addEventListener("focusin", (e) => {
		const btn = e.target instanceof Element ? e.target.closest("[data-info-tip]") : null;
		if (btn) show(btn, open?.btn === btn && open.pinned);
	});
	document.addEventListener("focusout", (e) => {
		if (!open) return;
		const next = e.relatedTarget instanceof Element ? e.relatedTarget : null;
		if (next && open.wrap.contains(next)) return;
		if (!open.pinned) close(false);
	});
	document.addEventListener("keydown", (e) => {
		if (e.key === "Escape" && open) { e.preventDefault(); close(true); }
	});
	addEventListener("scroll", () => close(false), { passive: true });
	addEventListener("resize", () => close(false), { passive: true });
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

// A nested destination can sit below the fold when the rail is short.
// Scroll only the navigation, leaving the content and its anchor untouched.
function revealNavItem(item) {
  const nav = document.getElementById("main-nav");
  if (!nav || !item || !item.offsetHeight || nav.scrollHeight <= nav.clientHeight) return;
  const bounds = nav.getBoundingClientRect();
  const row = item.getBoundingClientRect();
  if (row.bottom > bounds.bottom) nav.scrollTop += row.bottom - bounds.bottom + 8;
  else if (row.top < bounds.top) nav.scrollTop -= bounds.top - row.top + 8;
}

// Collapsible sidebar sections (System, Integrations): server renders active
// section open and others collapsed; manual toggles persist in localStorage.
(() => {
  const KEY_PREFIX = "huntdeck-nav-section:";
  const read = (name) => {
    try { return localStorage.getItem(KEY_PREFIX + name); } catch { return null; }
  };
  const write = (name, val) => {
    try { localStorage.setItem(KEY_PREFIX + name, val); } catch { /* ignore */ }
  };
  for (const btn of document.querySelectorAll("[data-nav-toggle-section]")) {
    const name = btn.dataset.navToggleSection;
    const sec = document.querySelector(`[data-nav-section="${name}"]`);
    if (!sec) continue;
    const head = btn.closest(".nav-group-head");
    const hasActive = Boolean(
      sec.querySelector('[aria-current="page"]') ||
      head?.querySelector('[aria-current="page"]')
    );
    const sync = (open) => {
      sec.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
    };
    if (hasActive) {
      sync(true);
    } else {
      const saved = read(name);
      if (saved === "open") sync(true);
      else if (saved === "closed") sync(false);
    }
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const next = sec.hidden;
      sync(next);
      write(name, next ? "open" : "closed");
      if (next) revealNavItem(sec.lastElementChild);
    });
  }
  const revealCurrent = () => {
    const current = document.querySelector('#main-nav [aria-current="page"]');
    const section = current?.closest(".nav-group-head")?.nextElementSibling;
    revealNavItem(section?.matches(".nav-section:not([hidden])") ? section.lastElementChild : current);
  };
  mount(revealCurrent);
  window.addEventListener("resize", revealCurrent);
})();

// Both normal polls and explicit sign-ins use the same server-rendered
// status. Keep the editable form, selection and unsaved draft in place.
function syncAccountStatus(root, page, signedInPlatform = "") {
  const summary = root.querySelector(".account-status");
  const nextSummary = page.querySelector(".account-status");
  if (summary && nextSummary && summary.innerHTML !== nextSummary.innerHTML) {
    summary.replaceChildren(...nextSummary.children);
  }
  for (const card of root.querySelectorAll(".acct[data-config-state]")) {
    const key = card.id.slice("acct-".length);
    // An immediate sign-in owns its progress until its own watcher finishes.
    if (key !== signedInPlatform && card.querySelector("[data-browser-signin] .is-busy")) continue;
    const next = page.getElementById(card.id);
    const badge = next?.querySelector("[data-connection-state]");
    if (!badge) continue;
    card.dataset.configState = next.dataset.configState;
    const rail = root.querySelector('[data-rail-state="' + CSS.escape(key) + '"]');
    for (const label of [card.querySelector("[data-connection-state]"), rail]) {
      if (!label) continue;
      label.className = badge.className;
      label.textContent = badge.textContent;
      if (badge.dataset.verifying) label.dataset.verifying = badge.dataset.verifying;
      else delete label.dataset.verifying;
    }
    if (rail) rail.title = badge.textContent;
    const detail = card.querySelector("[data-config-signin]");
    const fresh = next.querySelector("[data-config-signin]");
    if (detail && fresh) {
      detail.hidden = fresh.hidden;
      if (detail.innerHTML !== fresh.innerHTML) detail.replaceChildren(...fresh.childNodes);
    }
  }
}

// Immediate website sign-in ("Sign in now") across Accounts, Polling, and
// Browser tabs: stays on the current tab, animates progress in place, and
// refreshes only that platform's status badges/rows once sign-in finishes.
mount((root, signal) => {
  const applyRunning = (platform, busyLabel) => {
    for (const form of root.querySelectorAll(`form[data-browser-signin][data-platform="${CSS.escape(platform)}"]`)) {
      const btn = form.querySelector('button[type="submit"]');
      if (btn) {
        btn.disabled = true;
        btn.classList.add("is-busy");
        if (busyLabel) btn.textContent = busyLabel;
      }
      const chip = form.closest(".signin")?.querySelector(".chip");
      if (chip) {
        chip.className = "chip running";
        delete chip.dataset.verifying;
        if (busyLabel) chip.textContent = busyLabel;
      }
    }
    const card = root.getElementById?.(`acct-${platform}`) || document.getElementById(`acct-${platform}`);
    if (card) {
      const cardBadge = card.querySelector("[data-connection-state]");
      if (cardBadge) {
        cardBadge.className = "chip running";
        delete cardBadge.dataset.verifying;
        if (busyLabel) cardBadge.textContent = busyLabel;
      }
    }
    const railBadge = root.querySelector(`[data-rail-state="${CSS.escape(platform)}"]`);
    if (railBadge) {
      railBadge.className = "chip running";
      delete railBadge.dataset.verifying;
      if (busyLabel) railBadge.title = railBadge.textContent = busyLabel;
    }
  };

  const showSignInError = (form, msg) => {
    const bwrErr = root.querySelector(".bwr-err");
    const inlineErr = form.parentElement?.querySelector("[data-signin-error]");
    if (inlineErr) {
      inlineErr.textContent = msg;
      inlineErr.hidden = msg === "";
    } else if (bwrErr) {
      bwrErr.textContent = msg;
      bwrErr.hidden = msg === "";
    }
    const bwrInfo = root.querySelector(".bwr-info");
    if (bwrInfo && msg) bwrInfo.hidden = true;
  };

  const restoreButtons = (platform) => {
    for (const form of root.querySelectorAll(`form[data-browser-signin][data-platform="${CSS.escape(platform)}"]`)) {
      const btn = form.querySelector('button[type="submit"]');
      if (!btn) continue;
      btn.disabled = false;
      btn.classList.remove("is-busy");
      if (btn.dataset.labelIdle) btn.textContent = btn.dataset.labelIdle;
    }
  };

  const syncFromServer = async (platform) => {
    try {
      const res = await fetch(location.pathname + location.search, { cache: "no-store", credentials: "same-origin", signal });
      if (!res.ok) { restoreButtons(platform); return; }
      const html = await res.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const esc = CSS.escape(platform);

      if (signal.aborted) return;
      const curCard = document.getElementById(`acct-${platform}`);
      if (curCard) syncAccountStatus(root, doc, platform);

      // Polling table row & Browser tab item (Accounts [data-config-signin] was synced above)
      for (const curForm of root.querySelectorAll(`form[data-browser-signin][data-platform="${esc}"]`)) {
        const curCell = curForm.closest(".signins, .bwr-item");
        if (!curCell || curCard?.contains(curCell)) continue;
        const nextForm = doc.querySelector(`form[data-browser-signin][data-platform="${esc}"]`);
        const nextCell = nextForm?.closest(".signins, .bwr-item");
        if (nextCell) {
          curCell.innerHTML = nextCell.innerHTML;
          const current = curCell.closest(".sched-row")?.querySelector("[data-schedule-connection]");
          const updated = nextCell.closest(".sched-row")?.querySelector("[data-schedule-connection]");
          if (current && updated) {
            current.closest(".sched-row").dataset.planState = updated.closest(".sched-row").dataset.planState;
            current.replaceWith(updated);
            root.dispatchEvent(new Event("huntdeck:schedule-refresh"));
          }
        }
      }
    } catch {
      restoreButtons(platform);
    }
  };

  const watchSignIn = (platform, busyLabel) => {
    let attempts = 0;
    const poll = async () => {
      if (signal.aborted) return;
      attempts++;
      try {
        const res = await fetch("/settings/browser/status", { headers: { Accept: "application/json" }, cache: "no-store", signal });
        if (res.ok) {
          const data = await res.json();
          const active = Array.isArray(data.signing_in) && data.signing_in.includes(platform);
          if (active && attempts < 90) {
            applyRunning(platform, busyLabel);
            setTimeout(poll, 2000);
            return;
          }
        }
      } catch { /* fall through and sync DOM */ }
      await syncFromServer(platform);
    };
    setTimeout(poll, 2000);
  };

  // Resume watching if SSR rendered an already-active sign-in on initial load.
  for (const form of root.querySelectorAll("form[data-browser-signin][data-platform]")) {
    const btn = form.querySelector('button[type="submit"][disabled]');
    if (btn && form.dataset.platform) {
      btn.classList.add("is-busy");
      watchSignIn(form.dataset.platform, btn.dataset.labelBusy || btn.textContent);
    }
  }

  root.addEventListener("submit", async (e) => {
    const form = e.target?.closest?.("form[data-browser-signin]");
    if (!form) return;
    e.preventDefault();
    const btn = e.submitter || form.querySelector('button[type="submit"]');
    const platform = form.dataset.platform || form.querySelector('[name="platform"]')?.value || "";
    const busyLabel = btn?.dataset.labelBusy || "";
    showSignInError(form, "");
    if (platform) applyRunning(platform, busyLabel);
    try {
      const res = await fetch(form.action, {
        method: "POST",
        body: new FormData(form),
        headers: { Accept: "application/json" },
        credentials: "same-origin",
        signal,
      });
      const reply = await res.json();
      if (!res.ok || reply.error) {
        if (platform) await syncFromServer(platform);
        showSignInError(form, reply.error || "");
        return;
      }
      const bwrInfo = root.querySelector(".bwr-info");
      if (bwrInfo && reply.message) {
        bwrInfo.textContent = reply.message;
        bwrInfo.hidden = false;
      }
      if (reply.started && platform) {
        window.dispatchEvent(new CustomEvent("huntdeck:signin-started", { detail: { platform } }));
        watchSignIn(platform, busyLabel);
      }
    } catch {
      if (!signal.aborted) form.submit();
    }
  }, { signal });
});

mount((root, signal) => {
  const stateChip = root.querySelector?.("[data-browser-state]") || document.querySelector("[data-browser-state]");
  const closeBtn = root.querySelector?.("[data-browser-close]") || document.querySelector("[data-browser-close]");
  if (!stateChip || !closeBtn) return;
  const sync = () => { closeBtn.disabled = !stateChip.classList.contains("ok"); };
  sync();
  const obs = new MutationObserver(sync);
  obs.observe(stateChip, { attributes: true, attributeFilter: ["class"] });
  if (signal) signal.addEventListener("abort", () => obs.disconnect(), { once: true });
});
