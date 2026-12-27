// Keep a native disclosure under each record without scripts. With scripts,
// the button lives beside the row's labels and controls a full-width row.
(() => {
  function init(root, signal) {
    const list = root.querySelector(".q-results");
    if (!list) return;
    const menus = [...list.querySelectorAll(".q-picker")];
    const closeExcept = target => {
      for (const menu of menus) {
        if (menu.open && !menu.contains(target)) menu.open = false;
      }
    };
    for (const event of ["click", "focusin"]) {
      document.addEventListener(event, e => closeExcept(e.target), { signal });
    }
    for (const menu of menus) {
      const trigger = menu.querySelector("summary");
      menu.addEventListener("keydown", event => {
        if (!menu.open || event.key !== "Escape") return;
        event.preventDefault();
        event.stopPropagation();
        menu.open = false;
        trigger.focus({ preventScroll: true });
      }, { signal });
      menu.addEventListener("toggle", () => {
        if (menu.open) closeExcept(menu);
      }, { signal });
    }
    for (const button of list.querySelectorAll("button.q-disclosure")) {
      const row = button.closest("tr");
      const detail = row.nextElementSibling;
      if (!detail || detail.id !== button.getAttribute("aria-controls")) continue;
      const fallback = detail.querySelector("details.why-score");
      const panel = fallback?.querySelector(".q-breakdown");
      if (!panel) continue;
      const setOpen = open => {
        detail.hidden = !open;
        row.classList.toggle("showing-detail", open);
        button.setAttribute("aria-expanded", String(open));
      };
      setOpen(fallback.open);
      fallback.replaceWith(panel);
      button.hidden = false;
      button.addEventListener("click", () => setOpen(detail.hidden), { signal });
      button.addEventListener("keydown", event => {
        if (event.key !== "Escape" || detail.hidden) return;
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
      }, { signal });
    }
  }
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
