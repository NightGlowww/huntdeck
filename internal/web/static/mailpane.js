// The Email page on a wide screen: a row opens its message in the pane on
// the right (GET /email/{id}/pane), and the address keeps it (?open=), so
// a reload or Back shows it again. Narrower screens, and a middle, Ctrl or
// Cmd click, open the message's own page, as without this script. The
// pane's HTML is the server's, escaped like any page.
(() => {
  const wide = matchMedia("(min-width: 1280px)");
  const init = (_root, signal) => {
    const pane = document.querySelector("[data-mail-pane]");
    if (!pane) return;
    const list = pane.parentElement.querySelector(".mlist");
    const body = pane.querySelector(".mpane-body");
    const closeButton = pane.querySelector("[data-mail-close]");
    let asked = 0;
    let current = list?.querySelector('tr[data-mail].on');
    const display = (id) => {
      const u = new URL(location.href);
      if (id) u.searchParams.set("open", id);
      else u.searchParams.delete("open");
      history.replaceState(history.state, "", u);
      const refresh = _root.querySelector("[data-mail-refresh]");
      if (refresh) refresh.href = u.href;
      const lang = document.querySelector('.lang-switch input[name="next"]');
      if (lang) lang.value = u.pathname + u.search;
    };
    const unmark = () => {
      current?.classList.remove("on");
      current?.removeAttribute("aria-current");
    };
    const close = () => {
      ++asked; // a late response must not reopen a dismissed message
      pane.hidden = true;
      pane.removeAttribute("aria-busy");
      body.replaceChildren();
      unmark();
      display("");
      const back = current?.querySelector(".c-subj a") || _root.querySelector(".mfilter input[type=search]");
      back?.focus({ preventScroll: true });
      back?.scrollIntoView({ block: "nearest" });
      current = null;
    };
    closeButton.addEventListener("click", close, { signal });
    document.addEventListener("keydown", event => {
      if (event.key !== "Escape" || event.defaultPrevented || pane.hidden || !wide.matches ||
          event.target.closest("input, textarea, select, dialog, [contenteditable]") ||
          document.querySelector("dialog[open], [data-menu][open], [data-theme-toggle][aria-expanded=true]")) return;
      event.preventDefault();
      close();
    }, { signal });
    const show = async (row, keyboard = false) => {
      const id = row.dataset.mail;
      unmark();
      current = row;
      pane.hidden = false;
      body.replaceChildren();
      if (keyboard) closeButton.focus({ preventScroll: true });
      row.classList.add("on");
      row.setAttribute("aria-current", "true");
      const mine = ++asked;
      pane.setAttribute("aria-busy", "true");
      let html;
      try {
        const res = await fetch("/email/" + encodeURIComponent(id) + "/pane", { headers: { Accept: "text/html" }, signal });
        html = res.ok && !res.redirected ? await res.text() : null;
      } catch {
        html = null;
      }
      if (mine !== asked || signal.aborted) return; // another row was opened or page left
      pane.removeAttribute("aria-busy");
      if (html === null) {
        const box = document.createElement("section");
        box.className = "panel";
        const err = document.createElement("div");
        err.className = "empty-state err";
        err.textContent = t("Couldn't open that message. Try again, or open it on its own page.");
        err.setAttribute("role", "alert");
        const direct = row.querySelector(".c-subj a").cloneNode(true);
        direct.className = "link";
        err.append(" ", direct);
        box.append(err);
        body.replaceChildren(box);
      } else {
        body.innerHTML = html;
      }
      pane.scrollTop = 0;
      display(id);
    };

    // Before app.js's row links (capture): only a plain click, not on the
    // row's own links and buttons (its program, code, copy, verify link);
    // the subject's link opens in the pane like the row.
    list?.addEventListener("click", (e) => {
      if (!wide.matches || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const row = e.target.closest("tr[data-mail]");
      if (!row || String(getSelection())) return;
      const own = e.target.closest("a, button, input, [data-norow]");
      if (own && !own.closest(".c-subj")) return;
      e.preventDefault();
      e.stopPropagation();
      show(row, e.detail === 0);
    }, { capture: true, signal });

    // o or Enter on the row j and k marked (keys.js) opens it here too.
    document.addEventListener("keydown", (e) => {
      if (!wide.matches || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
      if (e.key !== "o" && e.key !== "Enter") return;
      if (e.target !== document.body) return;
      const row = list?.querySelector("tr.kb-row[data-mail]");
      if (!row) return;
      e.preventDefault();
      show(row, true);
    }, { capture: true, signal });
  };
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
