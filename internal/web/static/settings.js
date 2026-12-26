// Settings uses the same links at every width. Without scripts the full
// section and account lists remain available as links.
(() => {
  function picker(button, signal) {
    const list = document.getElementById(button.getAttribute("aria-controls"));
    const set = open => button.setAttribute("aria-expanded", String(open));
    const open = () => button.getAttribute("aria-expanded") === "true";
    button.hidden = false;
    button.addEventListener("click", () => {
      set(!open());
      for (const other of document.querySelectorAll('.settings-picker[aria-expanded="true"]')) {
        if (other !== button) other.setAttribute("aria-expanded", "false");
      }
      if (open()) list.querySelector('input[type="search"]')?.focus({ preventScroll: true });
    }, { signal });
    button.parentElement.addEventListener("keydown", event => {
      if (event.key !== "Escape" || !open()) return;
      if (event.target.type === "search" && event.target.value) return; // clear the query first
      event.preventDefault();
      set(false);
      button.focus({ preventScroll: true });
    }, { signal });
    list.addEventListener("click", event => {
      if (event.target.closest("a[href]") && !event.ctrlKey && !event.metaKey && !event.shiftKey) set(false);
    }, { signal });
  }

  function connections(rail, signal) {
    const box = rail.querySelector("[data-connection-search]");
    if (!box) return;
    const input = box.querySelector("input");
    const empty = rail.querySelector("[data-no-connections]");
    const links = [...rail.querySelectorAll("[data-acct-pick]")];
    const headings = [...rail.querySelectorAll(".acct-rail-head")];
    const filter = () => {
      const needle = input.value.trim().toLowerCase();
      let count = 0;
      for (const link of links) {
        const label = link.querySelector(".acct-nav-label").textContent;
        link.hidden = !(label + " " + link.dataset.acctPick).toLowerCase().includes(needle);
        if (!link.hidden) count++;
      }
      for (const heading of headings) {
        let match = heading.nextElementSibling;
        while (match?.matches("[data-acct-pick][hidden]")) match = match.nextElementSibling;
        heading.hidden = !match?.matches("[data-acct-pick]");
      }
      empty.hidden = count > 0;
    };
    box.hidden = false;
    input.addEventListener("input", filter, { signal });
    input.addEventListener("keydown", event => {
      if (event.key === "Enter" && !event.isComposing) {
        event.preventDefault();
        links.find(link => !link.hidden)?.click();
      }
    }, { signal });
    rail.addEventListener("click", event => {
      if (input.value && event.target.closest("[data-acct-pick]")) {
        input.value = "";
        filter();
      }
    }, { signal });
  }

  function schedule(root, form, signal) {
    // The controls are outside the form so "Run now" and "Reset to defaults"
    // remain separate POSTs. Only count edits to this form's actual fields.
    const fields = [...form.elements].filter(e => e.matches('input[type="checkbox"], input.interval'));
    const count = root.querySelector("[data-schedule-changes]");
    const save = root.querySelector("[data-save-schedule]");
    const undo = root.querySelector("[data-schedule-undo]");
    const changed = input => input.type === "checkbox"
      ? input.checked !== input.defaultChecked : input.value !== input.defaultValue;
    const warn = event => {
      event.preventDefault();
      event.returnValue = true;
    };
    const update = () => {
      const edits = fields.filter(changed);
      for (const input of fields) input.classList.toggle("edited", changed(input));
      const dirty = edits.length > 0;
      form.toggleAttribute("data-unsaved", dirty);
      if (dirty) window.addEventListener("beforeunload", warn, { signal });
      else window.removeEventListener("beforeunload", warn);
      count.hidden = undo.hidden = !dirty;
      count.textContent = edits.length === 1 ? count.dataset.single : count.dataset.message.replace("%s", edits.length);
      save.disabled = !dirty || document.documentElement.hasAttribute("data-read-only");
      for (const row of root.querySelectorAll(".sched-row")) {
        const enabled = row.querySelector(".sched-pf input").checked;
        row.classList.toggle("off", !enabled);
        row.querySelector("[data-schedule-off]").hidden = enabled;
        row.classList.toggle("edited", !!row.querySelector("input.edited"));
      }
    };
    root.addEventListener("input", event => {
      if (event.target.form === form) update();
    }, { signal });
    form.addEventListener("submit", () => window.removeEventListener("beforeunload", warn), { signal });
    window.addEventListener("pageshow", update, { signal });
    form.addEventListener("reset", () => {
      // The browser restores default values after dispatching reset.
      setTimeout(() => {
        if (signal.aborted) return;
        for (const field of fields) {
          if (field.classList.contains("interval")) field.dispatchEvent(new Event("input"));
        }
        update();
      }, 0);
    }, { signal });
    for (const button of root.querySelectorAll("[data-schedule-details]")) {
      const row = button.closest(".sched-row");
      if (!row.querySelector(".signin-acts, .signin .sp:not([data-recent-sync]), .sched-extras:not(:has(.terms-consequence))")) continue;
      const expand = on => {
        row.classList.toggle("compact", !on);
        button.setAttribute("aria-expanded", String(on));
      };
      expand(!!row.querySelector(".signin-why, .signin .failed, .ival-hint.bad, .sched-extra-web:target"));
      button.title = button.getAttribute("aria-label");
      button.hidden = false;
      button.addEventListener("click", () => expand(row.classList.contains("compact")), { signal });
    }
    update();
  }

  const init = (root, signal) => {
    const nav = root.querySelector("[data-settings-nav]");
    if (!nav) return;
    picker(nav.querySelector("[data-settings-toggle]"), signal);
    const rail = root.querySelector(".acct-rail");
    if (rail) {
      picker(rail.querySelector("[data-account-switch]"), signal);
      connections(rail, signal);
    }
    const form = root.querySelector("#sched");
    if (form) schedule(root, form, signal);
  };
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
