// The program's tabs stick below the workspace bar. Keep the index,
// fragment jumps and the current-section marker on the same reading line.
(() => {
  function init(root, signal) {
    const grid = root.querySelector(".polgrid");
    const tabs = root.querySelector(".ptabs");
    if (!grid || !tabs) return;
    const nav = grid.querySelector(".toc");
    const list = nav.querySelector(".toc-list");
    const toggle = nav.querySelector(".toc-toggle");
    const label = toggle.querySelector(".toc-current");
    const entries = Array.from(list.querySelectorAll('a[href^="#"]'), link => ({
      link, target: document.getElementById(link.hash.slice(1)),
    })).filter(item => item.target);
    if (!entries.length) return;

    const narrow = matchMedia("(max-width: 1000px)");
    let current, pinnedTop, line, frame;
    const expanded = () => toggle.getAttribute("aria-expanded") === "true";
    const close = () => toggle.setAttribute("aria-expanded", "false");
    const reveal = () => {
      if (!current || !list.clientHeight) return;
      const item = current.link.getBoundingClientRect(), box = list.getBoundingClientRect();
      if (item.top < box.top || item.bottom > box.bottom) {
        list.scrollTop += item.top - box.top - box.height / 3;
      }
    };
    const mark = () => {
      frame = 0;
      if (narrow.matches) {
        const box = nav.getBoundingClientRect();
        nav.classList.toggle("toc-pinned", box.top <= pinnedTop + 1);
        if (expanded()) nav.style.setProperty("--toc-bottom", box.bottom + "px");
      }
      const atEnd = scrollY > 0 && scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
      let active = entries[0];
      for (const entry of entries) {
        const y = entry.target.getBoundingClientRect().top;
        // A short last section cannot always scroll all the way to the top.
        if (atEnd && entry.link.hash === location.hash && y >= line - 2 && y < innerHeight) {
          active = entry;
          break;
        }
        if (y <= line + 32 || atEnd) active = entry;
        else break;
      }
      if (active === current) return;
      current?.link.removeAttribute("aria-current");
      current = active;
      current.link.setAttribute("aria-current", "location");
      label.textContent = current.link.textContent;
      if (!expanded()) reveal();
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(mark); };
    const measure = () => {
      toggle.hidden = !narrow.matches;
      if (toggle.hidden) {
        close();
        nav.classList.remove("toc-pinned");
      }
      const bottom = parseFloat(getComputedStyle(tabs).top) + tabs.getBoundingClientRect().height;
      pinnedTop = narrow.matches ? Math.floor(bottom) : Math.ceil(bottom) + 16;
      line = pinnedTop + (narrow.matches ? nav.offsetHeight + 12 : 0);
      const padding = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
      grid.style.setProperty("--toc-top", pinnedTop + "px");
      grid.style.setProperty("--policy-margin", Math.max(0, line - padding) + "px");
      if (toggle.hidden) reveal();
      schedule();
    };
    toggle.addEventListener("click", () => {
      if (expanded()) return close();
      const box = nav.getBoundingClientRect();
      if (box.bottom > innerHeight - 260 && box.top > pinnedTop) window.scrollBy(0, box.top - pinnedTop);
      nav.style.setProperty("--toc-bottom", nav.getBoundingClientRect().bottom + "px");
      toggle.setAttribute("aria-expanded", "true");
      reveal();
    }, { signal });
    list.addEventListener("click", event => {
      const link = event.target.closest("a");
      if (!link || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      if (expanded()) close();
      const target = document.getElementById(link.hash.slice(1));
      if (target) {
        target.tabIndex = -1;
        target.focus({ preventScroll: true });
      }
    }, { signal });
    nav.addEventListener("keydown", event => {
      if (event.key !== "Escape" || !expanded()) return;
      event.preventDefault();
      close();
      toggle.focus({ preventScroll: true });
    }, { signal });
    const outside = event => { if (expanded() && !nav.contains(event.target)) close(); };
    document.addEventListener("click", outside, { signal });
    document.addEventListener("focusin", outside, { signal });
    window.addEventListener("scroll", schedule, { passive: true, signal });
    window.addEventListener("hashchange", schedule, { signal });
    window.addEventListener("resize", measure, { signal });
    const observer = new ResizeObserver(measure);
    observer.observe(tabs);
    observer.observe(toggle);
    signal.addEventListener("abort", () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    }, { once: true });
    measure();
  }
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
