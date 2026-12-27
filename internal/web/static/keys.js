// Keyboard shortcuts, never while typing in a box: "?" lists them.
// - j and k move through a list's rows; Enter or o opens the row (in a new
//   tab with Shift); x ticks its checkbox.
// - g then a letter goes to a page.
// - "/" (app.js) focuses the search.
(() => {
  const pages = [
    ["h", "/", "Hunt board"],
    ["q", "/queue", "Hunt queue"],
    ["p", "/programs", "Programs"],
    ["i", "/invites", "Invites"],
    ["t", "/targets", "Targets"],
    ["c", "/changes", "Program changes"],
    ["d", "/disclosed", "Disclosed reports"],
    ["b", "/paid", "Bounty payouts"],
    ["s", "/stats", "Stats"],
    ["r", "/reports", "Reports"],
    ["e", "/email", "Project inbox"],
    ["u", "/standing", "Standing"],
    ["m", "/match", "Scope check"],
    ["a", "/api", "API"],
    [",", "/settings", "Sync & accounts"],
  ];
  const typing = (t) => t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName);
  const rows = () => [...document.querySelectorAll("main tr[data-href], main .nrow[data-href]")].filter((r) => r.offsetParent !== null);
  let cur = null; // the row j and k are on
  let g = 0; // when "g" was pressed, waiting for the page's letter
  let lastFocus = null;

  const mark = (row) => {
    cur?.classList.remove("kb-row");
    cur = row;
    if (!row) return;
    row.classList.add("kb-row");
    row.scrollIntoView({ block: "nearest" });
  };
  const open = (row, newTab) => {
    const url = row.dataset.href;
    if ("ext" in row.dataset || newTab) window.open(url, "_blank", "noopener,noreferrer");
    else if (window.HuntDeck) window.HuntDeck.navigate(url);
    else location.href = url;
  };
  if (window.HuntDeck) window.HuntDeck.onMount(() => { cur = null; });

  let help;
  const showHelp = () => {
    if (!help) {
      help = document.createElement("dialog");
      help.className = "kb-help";
      help.setAttribute("aria-label", t("Keyboard shortcuts"));
      const keys = [[/Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K", t("Quick navigation")], ["/", t("Search")], ["j / k", t("Next / previous row")], ["Enter or o", t("Open the row (Shift: in a new tab)")],
        ["x", t("Tick the row's checkbox")], ["n", t("A program's notes (on its page)")], ["v", t("Your saved views (Hunt board, Programs, Targets)")], ...pages.map(([k, , name]) => ["g " + k, t(name)]), ["?", t("These shortcuts")], ["Esc", t("Close")]];
      const h = document.createElement("h2");
      h.textContent = t("Keyboard shortcuts");
      const dl = document.createElement("dl");
      for (const [k, what] of keys) {
        const dt = document.createElement("dt");
        for (const part of k.split(" ")) {
          if (part === "/" && k !== "/") {
            const sep = document.createElement("span");
            sep.className = "kb-sep";
            sep.textContent = "/";
            dt.append(sep);
            continue;
          }
          if (part === "or") {
            const sep = document.createElement("span");
            sep.className = "kb-sep";
            sep.textContent = t("or");
            dt.append(sep);
            continue;
          }
          const kbd = document.createElement("kbd");
          kbd.textContent = part;
          dt.append(kbd);
        }
        const dd = document.createElement("dd");
        dd.textContent = what;
        dl.append(dt, dd);
      }
      const foot = document.createElement("div");
      foot.className = "kb-help-foot";
      const close = document.createElement("button");
      close.type = "button";
      close.className = "button secondary small";
      close.textContent = t("Close");
      close.addEventListener("click", () => help.close());
      foot.append(close);
      help.addEventListener("click", (e) => { if (e.target === help) help.close(); }); // the backdrop
      help.addEventListener("close", () => {
        if (lastFocus && lastFocus.isConnected && typeof lastFocus.focus === "function") lastFocus.focus();
        lastFocus = null;
      });
      help.append(h, dl, foot);
      document.body.append(help);
    }
    lastFocus = document.activeElement;
    help.showModal();
  };

  document.addEventListener("click", (e) => {
    if (e.target.closest("[data-keys-open]")) showHelp();
  });
  window.HuntDeck.onMount(root => {
    const button = root.querySelector("[data-keys-open]");
    if (button) button.hidden = false;
  });

  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented || e.repeat || typing(e.target) || help?.open) return;
    if (document.querySelector("dialog[open]")) return;
    if (g && Date.now() - g < 1500) {
      g = 0;
      const key = e.key.length === 1 ? e.key.toLowerCase() : e.key;
      const page = pages.find(([k]) => k === key);
      if (page) {
        e.preventDefault();
        if (window.HuntDeck) window.HuntDeck.navigate(page[1]);
        else location.href = page[1];
      }
      return;
    }
    g = 0;
    switch (e.key) {
      case "?":
        e.preventDefault();
        showHelp();
        return;
      case "g":
        g = Date.now();
        return;
      case "v": { // the page's saved views
        const menu = document.querySelector("[data-views]:not([hidden]) details");
        if (!menu) return;
        e.preventDefault();
        menu.open = !menu.open;
        if (menu.open) (menu.querySelector(".vrow a") || menu.querySelector("button"))?.focus();
        return;
      }
      case "n": { // a program's notes
        const tab = document.querySelector("[data-notes-tab]");
        if (!tab || tab.getAttribute("aria-current")) return;
        e.preventDefault();
        if (window.HuntDeck) window.HuntDeck.navigate(tab.href);
        else location.href = tab.href;
        return;
      }
      case "j":
      case "k": {
        const list = rows();
        if (!list.length) return;
        e.preventDefault();
        const i = list.indexOf(cur);
        const next = i < 0 ? (e.key === "j" ? 0 : list.length - 1) : Math.min(list.length - 1, Math.max(0, i + (e.key === "j" ? 1 : -1)));
        mark(list[next]);
        return;
      }
      case "Enter":
      case "o":
      case "O":
        // Enter on a focused link or button is its own.
        if (!cur || !cur.isConnected || (e.key === "Enter" && e.target !== document.body)) return;
        e.preventDefault();
        open(cur, e.shiftKey);
        return;
      case "x": {
        const box = cur?.isConnected && cur.querySelector("input[type=checkbox]");
        if (!box) return;
        e.preventDefault();
        box.click();
        return;
      }
      case "Escape":
        mark(null);
    }
  });
})();
