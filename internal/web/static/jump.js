// The dialog survives PJAX. Its source is the current, available
// navigation, never a history of searches or private program names.
(() => {
  const dialog = document.getElementById("jump");
  if (!dialog || !window.HuntDeck) return;
  const input = dialog.querySelector("input");
  const list = dialog.querySelector("[role=listbox]");
  const empty = dialog.querySelector(".jump-empty");
  const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘ K" : "Ctrl K";
  let choices = [];
  let selected = 0;

  function collect() {
    const entries = new Map();
    let group = dialog.dataset.workspace;
    const add = (el, path, title, section) => {
      if (!path?.startsWith("/") || path.startsWith("//") || el.target) return;
      const row = document.createElement("div");
      row.className = "jump-page";
      row.dataset.path = path;
      row.setAttribute("role", "option");
      const name = document.createElement("span");
      const context = document.createElement("small");
      name.textContent = title;
      context.textContent = section;
      row.append(el.querySelector("svg").cloneNode(true), name, context);
      entries.set(path, row);
    };
    for (const el of document.querySelectorAll("#main-nav .group, #main-nav a")) {
      if (!el.matches("a")) {
        group = el.textContent.trim();
        continue;
      }
      const parent = el.closest(".nav-section")?.previousElementSibling.querySelector(".group-label");
      add(el, el.getAttribute("href"), el.textContent.trim(), parent?.textContent || group);
    }
    for (const el of dialog.querySelector("template").content.children) {
      add(el, el.dataset.path, el.textContent.trim(), el.dataset.group);
    }
    list.replaceChildren(...entries.values());
    [...list.children].forEach((row, i) => row.id = "destination-" + i);
  }

  function select(index) {
    choices[selected]?.setAttribute("aria-selected", "false");
    if (!choices.length) {
      input.removeAttribute("aria-activedescendant");
      return;
    }
    selected = (index + choices.length) % choices.length;
    const row = choices[selected];
    row.setAttribute("aria-selected", "true");
    input.setAttribute("aria-activedescendant", row.id);
    row.scrollIntoView({block: "nearest"});
  }

  function filter() {
    const query = input.value.toLowerCase().trim().split(/\s+/);
    choices = [];
    for (const row of list.children) {
      const text = (row.textContent + " " + row.dataset.path).toLowerCase();
      row.hidden = !query.every(word => text.includes(word));
      row.setAttribute("aria-selected", "false");
      if (!row.hidden) choices.push(row);
    }
    empty.hidden = choices.length > 0;
    list.hidden = !choices.length;
    select(0);
  }

  function open() {
    if (document.querySelector("dialog[open], .sidebar.nav-open")) return;
    collect();
    input.value = "";
    dialog.showModal();
    filter();
    input.focus();
  }
  function visit(row) {
    if (!row) return;
    dialog.close();
    window.HuntDeck.navigate(row.dataset.path);
  }
  window.HuntDeck.onMount((root, signal) => {
    if (dialog.open) dialog.close();
    const button = root.querySelector("[data-jump-open]");
    if (!button) return;
    button.hidden = false;
    const key = button.querySelector("kbd");
    if (key) key.textContent = shortcut;
    button.addEventListener("click", open, { signal });
  });
  document.addEventListener("keydown", event => {
    if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.shiftKey) return;
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      if (dialog.open) dialog.close();
      else open();
    }
  });
  dialog.addEventListener("click", e => {
    if (e.target === dialog || e.target.closest("[data-jump-close]")) dialog.close();
    else visit(e.target.closest("[role=option]"));
  });
  input.addEventListener("input", filter);
  input.addEventListener("keydown", event => {
    if (event.isComposing) return;
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      select(selected + (event.key === "ArrowUp" ? -1 : 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      visit(choices[selected]);
    } else if (event.key === "Escape") {
      event.preventDefault();
      dialog.close();
    }
  });
})();
