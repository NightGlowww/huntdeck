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

  // Counts come from the very rows that will be displayed. Refreshes update
  // their saved state, without resetting drafts or hiding an open editor.
  function scheduleFilters(root, signal) {
    const group = root.querySelector(".plan-filters");
    const buttons = [...group.querySelectorAll("button")];
    const rows = [...root.querySelectorAll(".sched-row")];
    let selected = "all";
    const matches = (row, key) => key === "all" ||
      (key === "edited" ? row.classList.contains("edited") : row.dataset.planState === key);
    function apply(key = selected) {
      if (!rows.some(row => matches(row, key))) key = "all";
      selected = key;
      for (const button of buttons) {
        const value = button.dataset.planFilter;
        const count = rows.filter(row => matches(row, value)).length;
        button.querySelector("b").textContent = count;
        button.toggleAttribute("hidden", !count && value !== "attention");
        button.disabled = count === 0;
        button.setAttribute("aria-pressed", String(value === key));
      }
      for (const row of rows) row.hidden = !matches(row, key);
    }
    for (const button of buttons) {
      button.addEventListener("click", () => {
        apply(button.dataset.planFilter);
        group.dispatchEvent(new Event("huntdeck:plan-filter"));
      }, { signal });
    }
    root.addEventListener("huntdeck:schedule-refresh", () => {
      if (rows.some(row => !row.hidden && !matches(row, selected) &&
        (row.classList.contains("expanded") || row.contains(document.activeElement)))) apply("all");
      else apply();
    }, { signal });
    group.hidden = false;
    return apply;
  }

  function schedule(root, form, signal) {
    // The controls are outside the form so "Run now" and "Reset to defaults"
    // remain separate POSTs. Only count edits to this form's actual fields.
    const fields = [...form.elements].filter(e => e.matches('input[type="checkbox"], input.interval'));
    const filter = scheduleFilters(root, signal);
    const bar = root.querySelector("[data-save-bar]");
    const count = root.querySelector("[data-schedule-changes]");
    const terms = root.querySelector("[data-terms-feedback]");
    const save = root.querySelector("[data-save-schedule]");
    const undo = root.querySelector("[data-schedule-undo]");
    const changed = input => input.type === "checkbox"
      ? input.checked !== input.defaultChecked : input.value !== input.defaultValue;
    const warn = event => {
      event.preventDefault();
      event.returnValue = true;
    };
    const syncTerms = () => {
      const notes = [...root.querySelectorAll(":is(.sched-row[hidden], .plan-editor[hidden]) .sched-extra:has(input.edited:checked) .terms-consequence")];
      terms.hidden = !notes.length;
      terms.textContent = notes.map(node => node.dataset.saveNote).join(" ");
    };
    root.querySelector(".plan-filters").addEventListener("huntdeck:plan-filter", syncTerms, { signal });
    const update = () => {
      const edits = fields.filter(changed);
      for (const input of fields) input.classList.toggle("edited", changed(input));
      const dirty = edits.length > 0;
      form.toggleAttribute("data-unsaved", dirty);
      if (dirty) window.addEventListener("beforeunload", warn, { signal });
      else window.removeEventListener("beforeunload", warn);
      bar.hidden = count.hidden = undo.hidden = !dirty;
      count.textContent = edits.length === 1 ? count.dataset.single : count.dataset.message.replace("%s", edits.length);
      save.disabled = !dirty || document.documentElement.hasAttribute("data-read-only");
      for (const row of root.querySelectorAll(".sched-row")) {
        const enabled = row.querySelector(".plan-field-head input").checked;
        row.classList.toggle("off", !enabled);
        row.querySelector("[data-schedule-off]").hidden = enabled;
        const edited = !!row.querySelector("input.edited");
        row.classList.toggle("edited", edited);
        row.querySelector("[data-plan-edited]").hidden = !edited;
        const menu = row.querySelector("[data-run-menu]");
        if (menu) {
          if (!enabled) menu.open = false;
          menu.hidden = !enabled;
        }
      }
      filter();
      syncTerms();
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
    const closeMenus = except => {
      for (const menu of root.querySelectorAll("[data-run-menu][open]")) {
        if (menu !== except) menu.open = false;
      }
    };
    document.addEventListener("click", e => closeMenus(e.target.closest("[data-run-menu]")), { signal });
    document.addEventListener("focusin", e => {
      closeMenus(e.target.closest("[data-run-menu]"));
      if (bar.hidden || !e.target.closest(".sched-row")) return;
      if (e.target.getBoundingClientRect().bottom > bar.getBoundingClientRect().top) {
        e.target.scrollIntoView({ block: "center" });
      }
    }, { signal });
    for (const menu of root.querySelectorAll("[data-run-menu]")) {
      const trigger = menu.querySelector("summary");
      menu.addEventListener("toggle", () => {
        if (!menu.open) return;
        closeMenus(menu);
        const space = window.innerHeight - trigger.getBoundingClientRect().bottom;
        menu.classList.toggle("above", space < menu.querySelector("form").offsetHeight + 82);
      }, { signal });
      menu.addEventListener("keydown", event => {
        if (!menu.open || event.key !== "Escape") return;
        event.preventDefault();
        event.stopPropagation();
        menu.open = false;
        trigger.focus({ preventScroll: true });
      }, { signal });
    }

    const onFragment = () => {
      const target = document.getElementById(location.hash.slice(1));
      if (!target || !root.contains(target)) return;
      if (target.closest(".sched-row[hidden]")) filter("all");
      const editor = target.closest(".plan-editor");
      if (editor?.hidden) editor.closest(".sched-row").querySelector("[data-schedule-details]").click();
      const history = target.closest(".plan-history");
      if (history) history.open = true;
      if (editor || history) target.scrollIntoView({ block: "nearest" });
    };
    for (const button of root.querySelectorAll("[data-schedule-details]")) {
      const row = button.closest(".sched-row");
      const panel = document.getElementById(button.getAttribute("aria-controls"));
      const expand = on => {
        panel.hidden = !on;
        row.classList.toggle("expanded", on);
        button.setAttribute("aria-expanded", String(on));
        button.setAttribute("aria-label", on ? button.dataset.labelClose : button.dataset.labelOpen);
        button.querySelector("span").textContent = on ? button.dataset.close : button.dataset.open;
        if (!bar.hidden) syncTerms();
      };
      button.hidden = false;
      expand(!!panel.querySelector(".ival-hint.bad, :target"));
      row.querySelector(".sched-main").addEventListener("click", event => {
        if (event.target.closest("details, a, input")) return;
        if (!button.contains(event.target) && window.getSelection()?.type === "Range") return;
        expand(panel.hidden);
      }, { signal });
      panel.addEventListener("invalid", () => { filter("all"); expand(true); }, { capture: true, signal });
      row.addEventListener("keydown", event => {
        if (event.key !== "Escape" || panel.hidden || event.defaultPrevented) return;
        expand(false);
        button.focus();
      }, { signal });
    }
    window.addEventListener("hashchange", onFragment, { signal });
    onFragment();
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
