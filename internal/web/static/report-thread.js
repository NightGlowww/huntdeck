// Progressive enhancements for /reports/{id}: filter activity stream,
// flip chronological order, copy raw Markdown replies, and expand/collapse
// long replies. Cleanly re-binds across PJAX transitions via HuntDeck.onMount.
(() => {
  const tr = (msg, ...args) => (typeof window.t === "function" ? window.t(msg, ...args) : msg);

  const init = (root, signal) => {
    const scope = root || document;
    const thread = scope.querySelector("[data-rthread]");
    const writeup = scope.querySelector("[data-rwriteup]");
    if (!thread && !writeup) return;

    const list = thread?.querySelector("[data-thread-list]");
    const empty = thread?.querySelector("[data-thread-empty]");
    const emptyReplies = thread?.querySelector("[data-thread-empty-replies]");
    const emptyStatus = thread?.querySelector("[data-thread-empty-status]");
    const filterButtons = thread ? [...thread.querySelectorAll("[data-thread-filter]")] : [];
    const orderBtn = thread?.querySelector("[data-thread-order]");
    const orderLabel = thread?.querySelector("[data-thread-order-label]");

    const items = () => (list ? [...list.querySelectorAll("[data-thread-item]")] : []);

    const applyFilter = (kind) => {
      for (const btn of filterButtons) {
        btn.setAttribute("aria-pressed", String(btn.dataset.threadFilter === kind));
      }
      if (!list) return;
      let shown = 0;
      for (const item of items()) {
        const match =
          kind === "all" ||
          (kind === "replies" && item.dataset.reply === "1") ||
          (kind === "status" && item.dataset.status === "1");
        item.hidden = !match;
        if (match) shown++;
      }
      if (empty) {
        const isEmpty = shown === 0;
        empty.hidden = !isEmpty;
        list.hidden = isEmpty;
        if (emptyReplies) emptyReplies.hidden = !(isEmpty && kind === "replies");
        if (emptyStatus) emptyStatus.hidden = !(isEmpty && kind === "status");
      }
    };

    for (const btn of filterButtons) {
      btn.addEventListener("click", () => {
        applyFilter(btn.dataset.threadFilter || "all");
      }, { signal });
    }

    if (orderBtn && list) {
      orderBtn.addEventListener("click", () => {
        const current = orderBtn.dataset.threadOrder === "desc" ? "desc" : "asc";
        const next = current === "desc" ? "asc" : "desc";
        orderBtn.dataset.threadOrder = next;
        orderBtn.setAttribute("aria-pressed", String(next === "desc"));
        if (orderLabel) {
          orderLabel.textContent = next === "desc" ? tr("Newest first") : tr("Oldest first");
        }
        const sorted = items().sort((a, b) => {
          const ia = Number(a.dataset.idx || 0);
          const ib = Number(b.dataset.idx || 0);
          return next === "desc" ? ib - ia : ia - ib;
        });
        list.append(...sorted);
      }, { signal });
    }

    const copyTimers = new WeakMap();
    const copyFallback = (text) => {
      const was = document.activeElement;
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.append(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch { ok = false; }
      ta.remove();
      was?.focus?.();
      if (!ok) throw new Error("copy failed");
    };
    const copyText = async (text) => {
      if (navigator.clipboard && window.isSecureContext && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(text);
          return;
        } catch {
          // Fall back when Clipboard API rejects (e.g. non-secure LAN context).
        }
      }
      copyFallback(text);
    };

    const handleActionClick = (e) => {
      const expandBtn = e.target.closest("[data-thread-expand]");
      if (expandBtn) {
        const card = expandBtn.closest(".rcomment, [data-rwriteup]");
        const wrap = card?.querySelector("[data-collapsible]");
        if (!wrap) return;
        const expanded = wrap.dataset.collapsed !== "false";
        wrap.dataset.collapsed = expanded ? "false" : "true";
        expandBtn.setAttribute("aria-expanded", String(expanded));
        const label = expandBtn.querySelector("span");
        if (label) {
          const expandTxt = expandBtn.dataset.labelExpand || tr("Show full reply");
          const collapseTxt = expandBtn.dataset.labelCollapse || tr("Collapse reply");
          label.textContent = expanded ? collapseTxt : expandTxt;
        }
        if (!expanded && card.getBoundingClientRect().top < 72) {
          card.scrollIntoView({ block: "nearest" });
        }
        return;
      }

      const copyBtn = e.target.closest("[data-thread-copy]");
      if (!copyBtn) return;
      const sel = copyBtn.dataset.threadCopy;
      const src = sel ? (thread?.querySelector(sel) || writeup?.querySelector(sel) || document.querySelector(sel)) : null;
      if (!src) return;
      const raw = src.tagName === "TEMPLATE" ? src.content.textContent : src.textContent;
      const prevTitle = copyBtn.dataset.origTitle ?? copyBtn.getAttribute("title") ?? "";
      const prevLabel = copyBtn.dataset.origLabel ?? copyBtn.getAttribute("aria-label") ?? "";
      copyBtn.dataset.origTitle = prevTitle;
      copyBtn.dataset.origLabel = prevLabel;

      const finish = (ok) => {
        const msg = ok ? tr("Copied") : tr("Couldn't copy");
        copyBtn.classList.toggle("copied", ok);
        copyBtn.setAttribute("title", msg);
        copyBtn.setAttribute("aria-label", msg);
        window.hdToast?.(msg);
        clearTimeout(copyTimers.get(copyBtn));
        const timer = setTimeout(() => {
          copyTimers.delete(copyBtn);
          if (!copyBtn.isConnected) return;
          copyBtn.classList.remove("copied");
          if (prevTitle) copyBtn.setAttribute("title", prevTitle);
          else copyBtn.removeAttribute("title");
          if (prevLabel) copyBtn.setAttribute("aria-label", prevLabel);
          else copyBtn.removeAttribute("aria-label");
        }, 1500);
        copyTimers.set(copyBtn, timer);
      };

      copyText(raw).then(() => finish(true), () => finish(false));
    };

    if (thread) thread.addEventListener("click", handleActionClick, { signal });
    if (writeup) writeup.addEventListener("click", handleActionClick, { signal });

    signal?.addEventListener("abort", () => {
      for (const container of [thread, writeup]) {
        if (!container) continue;
        for (const btn of container.querySelectorAll("[data-thread-copy]")) {
          clearTimeout(copyTimers.get(btn));
        }
      }
    }, { once: true });
  };

  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
