// 1Password integration controls: connection test, sync trigger, and
// platform credential picker (binds immutable op:// references only).
(() => {
  const t = (msg, ...args) => (typeof window.t === "function" ? window.t(msg, ...args) : msg);

  const signInRedirect = () => {
    location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search + location.hash));
  };

  const fetchJSON = async (url, options, signal) => {
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(onAbort, 15000);
    try {
      const response = await fetch(url, {
        credentials: "same-origin",
        cache: "no-store",
        ...options,
        signal: controller.signal,
      });
      if (response.redirected && new URL(response.url).pathname === "/login") {
        return { login: true, response, data: null };
      }
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      return { login: false, response, data };
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort", onAbort);
    }
  };

  const setStatus = (el, text, kind) => {
    if (!el) return;
    el.textContent = text || "";
    el.classList.toggle("bad", kind === "bad");
    el.classList.toggle("ok", kind === "ok");
    el.hidden = !text;
  };

  const initTestAndSync = (card, signal) => {
    const testBtn = card.querySelector("[data-op-test]");
    const statusEl = card.querySelector("[data-op-test-status]");
    const form = card.querySelector("form[data-config-form]");
    const syncForm = card.querySelector("form[data-op-sync-form]");

    if (testBtn && form) {
      testBtn.addEventListener("click", async () => {
        if (testBtn.disabled) return;
        const payload = {};
        for (const name of [
          "HUNTDECK_1PASSWORD_PROVIDER",
          "HUNTDECK_1PASSWORD_TOKEN",
          "HUNTDECK_1PASSWORD_URL",
          "HUNTDECK_1PASSWORD_VAULT",
          "HUNTDECK_1PASSWORD_PROXY",
        ]) {
          const el = form.elements.namedItem(name);
          if (el && !el.disabled) payload[name] = el.value;
        }
        for (const name of ["clear_HUNTDECK_1PASSWORD_TOKEN", "clear_HUNTDECK_1PASSWORD_PROXY"]) {
          const el = form.elements.namedItem(name);
          if (el && !el.disabled && el.checked) payload[name] = "1";
        }
        testBtn.disabled = true;
        setStatus(statusEl, t("Testing 1Password connection…"), "");
        try {
          const { login, response, data } = await fetchJSON("/settings/1password/test", {
            method: "POST",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/json",
            },
            body: JSON.stringify(payload),
          }, signal);
          if (login) {
            signInRedirect();
            return;
          }
          if (signal.aborted) return;
          if (response.ok && data?.ok) {
            const count = Number(data.count || 0);
            const msg = count === 1
              ? t("Connected to 1Password (1 vault accessible).")
              : t("Connected to 1Password (%d vaults accessible).", count);
            setStatus(statusEl, msg, "ok");
          } else {
            setStatus(statusEl, data?.error || t("Could not connect to 1Password."), "bad");
          }
        } catch {
          if (!signal.aborted) {
            setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
          }
        } finally {
          if (!signal.aborted) testBtn.disabled = false;
        }
      }, { signal });
    }

    if (syncForm) {
      const syncBtn = syncForm.querySelector("[data-op-sync]");
      syncForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (syncBtn?.disabled) return;
        if (syncBtn) syncBtn.disabled = true;
        setStatus(statusEl, t("Scheduling 1Password refresh…"), "");
        try {
          const { login, response, data } = await fetchJSON("/settings/1password/sync", {
            method: "POST",
            headers: { Accept: "application/json" },
          }, signal);
          if (login) {
            signInRedirect();
            return;
          }
          if (signal.aborted) return;
          if (response.ok && data?.ok) {
            location.assign("/settings?tab=accounts&msg=accounts-reconnecting#acct-onepassword");
            return;
          }
          setStatus(statusEl, data?.error || t("Could not schedule 1Password refresh."), "bad");
        } catch {
          if (!signal.aborted) {
            setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
          }
        } finally {
          if (!signal.aborted && syncBtn) syncBtn.disabled = false;
        }
      }, { signal });
    }
  };

  const initBinder = (details, signal) => {
    const platform = (details.dataset.platform || "").trim();
    const form = details.closest("form[data-config-form]");
    const vaultSel = details.querySelector("[data-op-vault]");
    const searchInput = details.querySelector("[data-op-search]");
    const itemSel = details.querySelector("[data-op-item]");
    const applyBtn = details.querySelector("[data-op-apply]");
    const preview = details.querySelector("[data-op-preview]");
    const statusEl = details.querySelector("[data-op-bind-status]");
    if (!platform || !form || !vaultSel || !itemSel || !applyBtn || !preview) return;

    let vaultsLoaded = false;
    let searchTimer = 0;
    let itemSeq = 0;
    let fieldSeq = 0;
    let currentSuggestions = [];

    signal.addEventListener("abort", () => {
      if (searchTimer) {
        clearTimeout(searchTimer);
        searchTimer = 0;
      }
    }, { once: true });

    const clearPreview = () => {
      currentSuggestions = [];
      applyBtn.disabled = true;
      preview.replaceChildren();
      preview.hidden = true;
    };

    const renderSuggestions = (data) => {
      const suggestions = Array.isArray(data?.suggestions) ? data.suggestions : [];
      currentSuggestions = suggestions;
      preview.replaceChildren();
      if (!suggestions.length) {
        const empty = document.createElement("p");
        empty.className = "muted small op-preview-empty";
        empty.textContent = t("No matching credential fields found on this item.");
        preview.append(empty);
        preview.hidden = false;
        applyBtn.disabled = true;
        return;
      }
      const list = document.createElement("ul");
      list.className = "op-preview-list";
      for (const s of suggestions) {
        const li = document.createElement("li");
        const nameEl = document.createElement("strong");
        nameEl.textContent = s.field || "";
        const arrow = document.createTextNode(" ← ");
        const srcEl = document.createElement("span");
        srcEl.className = "muted small";
        srcEl.textContent = s.source_label || s.source_type || "";
        const codeEl = document.createElement("code");
        codeEl.textContent = s.op_ref || "";
        li.append(nameEl, arrow, srcEl, codeEl);
        list.append(li);
      }
      preview.append(list);
      preview.hidden = false;
      applyBtn.disabled = false;
    };

    const loadFields = async () => {
      const vaultID = vaultSel.value;
      const itemID = itemSel.value;
      clearPreview();
      if (!vaultID || !itemID) {
        setStatus(statusEl, "", "");
        return;
      }
      const seq = ++fieldSeq;
      setStatus(statusEl, t("Inspecting item fields…"), "");
      try {
        const qs = new URLSearchParams({ vault: vaultID, item: itemID, platform });
        const { login, response, data } = await fetchJSON(
          `/settings/1password/item-fields?${qs.toString()}`,
          { method: "GET", headers: { Accept: "application/json" } },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted || seq !== fieldSeq) return;
        if (!response.ok || !data) {
          setStatus(statusEl, data?.error || t("Could not read 1Password item fields."), "bad");
          return;
        }
        setStatus(statusEl, "", "");
        renderSuggestions(data);
      } catch {
        if (!signal.aborted && seq === fieldSeq) {
          setStatus(statusEl, t("Could not read 1Password item fields."), "bad");
        }
      }
    };

    const loadItems = async () => {
      const vaultID = vaultSel.value;
      const q = (searchInput?.value || "").trim();
      clearPreview();
      itemSel.replaceChildren();
      const placeholder = document.createElement("option");
      placeholder.value = "";
      if (!vaultID) {
        placeholder.textContent = t("Select a vault first…");
        itemSel.append(placeholder);
        return;
      }
      placeholder.textContent = t("Loading items…");
      itemSel.append(placeholder);
      const seq = ++itemSeq;
      setStatus(statusEl, "", "");
      try {
        const qs = new URLSearchParams({ vault: vaultID, platform });
        if (q) qs.set("q", q);
        const { login, response, data } = await fetchJSON(
          `/settings/1password/items?${qs.toString()}`,
          { method: "GET", headers: { Accept: "application/json" } },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted || seq !== itemSeq) return;
        if (!response.ok || !data) {
          placeholder.textContent = t("Could not load items");
          setStatus(statusEl, data?.error || t("Could not list 1Password items."), "bad");
          return;
        }
        const items = Array.isArray(data.items) ? data.items : [];
        itemSel.replaceChildren();
        const firstOpt = document.createElement("option");
        firstOpt.value = "";
        firstOpt.textContent = items.length ? t("Select an item…") : t("No matching items");
        itemSel.append(firstOpt);
        for (const it of items) {
          const opt = document.createElement("option");
          opt.value = it.id || "";
          opt.textContent = it.recommended ? `${it.title} ★` : (it.title || it.id || "");
          itemSel.append(opt);
        }
        if (items.length === 1 && items[0].recommended) {
          itemSel.value = items[0].id;
          void loadFields();
        }
      } catch {
        if (!signal.aborted && seq === itemSeq) {
          placeholder.textContent = t("Could not load items");
          setStatus(statusEl, t("Could not list 1Password items."), "bad");
        }
      }
    };

    const loadVaults = async () => {
      if (vaultsLoaded) return;
      vaultsLoaded = true;
      vaultSel.replaceChildren();
      const loading = document.createElement("option");
      loading.value = "";
      loading.textContent = t("Loading vaults…");
      vaultSel.append(loading);
      setStatus(statusEl, "", "");
      try {
        const { login, response, data } = await fetchJSON(
          "/settings/1password/vaults",
          { method: "GET", headers: { Accept: "application/json" } },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted) return;
        if (!response.ok || !data) {
          vaultsLoaded = false;
          loading.textContent = t("Could not load vaults");
          setStatus(statusEl, data?.error || t("Could not list 1Password vaults."), "bad");
          return;
        }
        const vaults = Array.isArray(data.vaults) ? data.vaults : [];
        vaultSel.replaceChildren();
        if (!vaults.length) {
          const empty = document.createElement("option");
          empty.value = "";
          empty.textContent = t("No accessible vaults");
          vaultSel.append(empty);
          return;
        }
        const pref = String(data.default_vault || "").trim().toLowerCase();
        let selectedID = vaults[0].id;
        for (const v of vaults) {
          const opt = document.createElement("option");
          opt.value = v.id || "";
          opt.textContent = v.title || v.id || "";
          vaultSel.append(opt);
          if (pref && (String(v.id || "").toLowerCase() === pref || String(v.title || "").toLowerCase() === pref)) {
            selectedID = v.id;
          }
        }
        vaultSel.value = selectedID;
        void loadItems();
      } catch {
        if (!signal.aborted) {
          vaultsLoaded = false;
          loading.textContent = t("Could not load vaults");
          setStatus(statusEl, t("Could not list 1Password vaults."), "bad");
        }
      }
    };

    const applyBindings = () => {
      if (!currentSuggestions.length) return;
      const methodEl = form.querySelector("[data-connection-method]");
      const panelHits = new Set();
      for (const s of currentSuggestions) {
        if (!s.field || !s.op_ref) continue;
        const input = form.querySelector(`[name="${CSS.escape(s.field)}"]`);
        const panel = input?.closest("[data-connection-panel]");
        if (panel?.dataset.connectionPanel) panelHits.add(panel.dataset.connectionPanel);
      }
      if (methodEl && methodEl.tagName === "SELECT" && panelHits.size > 0 && !panelHits.has(methodEl.value)) {
        const preferred = ["login", "api", "session"].find((k) => panelHits.has(k)) || [...panelHits][0];
        if (preferred) {
          methodEl.value = preferred;
          methodEl.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      let applied = 0;
      for (const s of currentSuggestions) {
        if (!s.field || !s.op_ref) continue;
        const input = form.querySelector(`[name="${CSS.escape(s.field)}"]`);
        if (!input || input.disabled) continue;
        for (let p = input.parentElement; p && p !== form; p = p.parentElement) {
          if (p.tagName === "DETAILS") p.open = true;
        }
        input.value = s.op_ref;
        const clearBox = form.querySelector(`[name="clear_${CSS.escape(s.field)}"]`);
        if (clearBox) clearBox.checked = false;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
        applied++;
      }
      if (applied === 1) {
        setStatus(statusEl, t("Applied 1 1Password binding. Save and connect to use it."), "ok");
      } else if (applied > 1) {
        setStatus(statusEl, t("Applied %d 1Password bindings. Save and connect to use them.", applied), "ok");
      } else {
        setStatus(statusEl, t("No fields matched the selected connection method."), "bad");
      }
    };

    details.addEventListener("toggle", () => {
      if (details.open) void loadVaults();
    }, { signal });
    if (details.open) void loadVaults();

    vaultSel.addEventListener("change", () => {
      void loadItems();
    }, { signal });

    itemSel.addEventListener("change", () => {
      void loadFields();
    }, { signal });

    searchInput?.addEventListener("input", () => {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        searchTimer = 0;
        void loadItems();
      }, 250);
    }, { signal });

    applyBtn.addEventListener("click", applyBindings, { signal });
  };

  const init = (root, signal) => {
    const scope = root || document;
    const opCard = scope.querySelector("#acct-onepassword");
    if (opCard) initTestAndSync(opCard, signal);
    for (const details of scope.querySelectorAll("[data-op-bind]")) {
      initBinder(details, signal);
    }
  };

  if (window.HuntDeck && typeof window.HuntDeck.onMount === "function") {
    window.HuntDeck.onMount(init);
  } else {
    init(document, new AbortController().signal);
  }
})();
