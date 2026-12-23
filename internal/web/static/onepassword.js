// 1Password integration controls: connection test, verify all bindings,
// auto-discovery, sync trigger, manual/auto credential picker, local-to-1P
// migration, and program test credential upsert.
(() => {
  const t = (msg, ...args) => (typeof window.t === "function" ? window.t(msg, ...args) : msg);

  const signInRedirect = () => {
    location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search + location.hash));
  };

  const fetchJSON = async (url, options, signal) => {
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(onAbort, 25000);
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

  const populateVaultSelect = async (vaultSel, signal, onReady) => {
    vaultSel.replaceChildren();
    const loading = document.createElement("option");
    loading.value = "";
    loading.textContent = t("Loading vaults…");
    vaultSel.append(loading);
    try {
      const { login, response, data } = await fetchJSON(
        "/settings/1password/vaults",
        { method: "GET", headers: { Accept: "application/json" } },
        signal
      );
      if (login) {
        signInRedirect();
        return { ok: false };
      }
      if (signal.aborted) return { ok: false };
      if (!response.ok || !data) {
        loading.textContent = t("Could not load vaults");
        return { ok: false, error: data?.error || t("Could not list 1Password vaults.") };
      }
      const vaults = Array.isArray(data.vaults) ? data.vaults : [];
      vaultSel.replaceChildren();
      if (!vaults.length) {
        const empty = document.createElement("option");
        empty.value = "";
        empty.textContent = t("No accessible vaults");
        vaultSel.append(empty);
        return { ok: true, vaults: [] };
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
      if (typeof onReady === "function") onReady(selectedID);
      return { ok: true, vaults };
    } catch {
      if (!signal.aborted) loading.textContent = t("Could not load vaults");
      return { ok: false, error: t("Could not list 1Password vaults.") };
    }
  };

  const initTestSyncVerify = (card, signal) => {
    const testBtn = card.querySelector("[data-op-test]");
    const verifyBtn = card.querySelector("[data-op-verify]");
    const verifyBox = card.querySelector("[data-op-verify-results]");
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
            headers: { Accept: "application/json", "Content-Type": "application/json" },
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
          if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
        } finally {
          if (!signal.aborted) testBtn.disabled = false;
        }
      }, { signal });
    }

    if (verifyBtn && verifyBox) {
      verifyBtn.addEventListener("click", async () => {
        if (verifyBtn.disabled) return;
        verifyBtn.disabled = true;
        verifyBox.replaceChildren();
        verifyBox.hidden = true;
        setStatus(statusEl, t("Verifying all 1Password references…"), "");
        try {
          const { login, response, data } = await fetchJSON("/settings/1password/verify", {
            method: "POST",
            headers: { Accept: "application/json" },
          }, signal);
          if (login) {
            signInRedirect();
            return;
          }
          if (signal.aborted) return;
          if (!response.ok || !data) {
            setStatus(statusEl, data?.error || t("Could not verify 1Password references."), "bad");
            return;
          }
          const total = Number(data.total || 0);
          const passed = Number(data.passed || 0);
          const failed = Number(data.failed || 0);
          if (total === 0) {
            setStatus(statusEl, t("No op:// references are currently configured."), "");
            return;
          }
          setStatus(
            statusEl,
            failed === 0
              ? t("Verified %d of %d 1Password references.", passed, total)
              : t("%d of %d 1Password references failed verification.", failed, total),
            failed === 0 ? "ok" : "bad"
          );
          const list = document.createElement("ul");
          list.className = "op-verify-list";
          for (const item of Array.isArray(data.results) ? data.results : []) {
            const li = document.createElement("li");
            li.className = item.ok ? "ok" : "bad";
            const badge = document.createElement("span");
            badge.className = `chip ${item.ok ? "ok" : "failed"}`;
            badge.textContent = item.ok ? t("OK") : t("Failed");
            const label = document.createElement("strong");
            label.textContent = `${item.group}.${item.field}`;
            li.append(badge, label);
            if (!item.ok && item.error) {
              const errSpan = document.createElement("span");
              errSpan.className = "muted small";
              errSpan.textContent = item.error;
              li.append(errSpan);
            }
            list.append(li);
          }
          verifyBox.append(list);
          verifyBox.hidden = false;
        } catch {
          if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
        } finally {
          if (!signal.aborted) verifyBtn.disabled = false;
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
          if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
        } finally {
          if (!signal.aborted && syncBtn) syncBtn.disabled = false;
        }
      }, { signal });
    }
  };

  const initDiscover = (details, signal) => {
    const vaultSel = details.querySelector("[data-op-discover-vault]");
    const scanBtn = details.querySelector("[data-op-discover-scan]");
    const listBox = details.querySelector("[data-op-discover-list]");
    const actionsBox = details.querySelector("[data-op-discover-actions]");
    const applyBtn = details.querySelector("[data-op-discover-apply]");
    const statusEl = details.querySelector("[data-op-discover-status]");
    if (!vaultSel || !scanBtn || !listBox || !actionsBox || !applyBtn) return;

    let vaultsLoaded = false;
    const ensureVaults = async () => {
      if (vaultsLoaded) return;
      vaultsLoaded = true;
      const res = await populateVaultSelect(vaultSel, signal);
      if (!res.ok) {
        vaultsLoaded = false;
        if (res.error) setStatus(statusEl, res.error, "bad");
      }
    };

    details.addEventListener("toggle", () => {
      if (details.open) void ensureVaults();
    }, { signal });
    if (details.open) void ensureVaults();

    scanBtn.addEventListener("click", async () => {
      if (scanBtn.disabled) return;
      scanBtn.disabled = true;
      listBox.replaceChildren();
      listBox.hidden = true;
      actionsBox.hidden = true;
      setStatus(statusEl, t("Scanning vault for matching accounts…"), "");
      try {
        const qs = new URLSearchParams();
        if (vaultSel.value) qs.set("vault", vaultSel.value);
        const { login, response, data } = await fetchJSON(
          `/settings/1password/discover?${qs.toString()}`,
          { method: "GET", headers: { Accept: "application/json" } },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted) return;
        if (!response.ok || !data) {
          setStatus(statusEl, data?.error || t("Could not scan 1Password vault."), "bad");
          return;
        }
        const matches = Array.isArray(data.matches) ? data.matches : [];
        if (!matches.length) {
          setStatus(statusEl, t("No matching accounts or integrations were found in this vault."), "");
          return;
        }
        const ul = document.createElement("ul");
        ul.className = "op-discover-groups";
        let selectable = 0;
        for (const m of matches) {
          const li = document.createElement("li");
          li.className = "op-discover-group";
          const head = document.createElement("div");
          head.className = "op-discover-head";
          const title = document.createElement("strong");
          title.textContent = m.label || m.group;
          const itemSpan = document.createElement("span");
          itemSpan.className = "muted small";
          itemSpan.textContent = m.item_title || "";
          head.append(title, itemSpan);
          li.append(head);

          const fieldsUl = document.createElement("ul");
          fieldsUl.className = "op-discover-fields";
          for (const sg of Array.isArray(m.suggestions) ? m.suggestions : []) {
            const fli = document.createElement("li");
            const label = document.createElement("label");
            label.className = "check";
            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.dataset.opDiscoverField = sg.field || "";
            cb.dataset.opDiscoverRef = sg.op_ref || "";
            cb.checked = !sg.already_op;
            if (!sg.already_op) selectable++;
            const nameEl = document.createElement("code");
            nameEl.textContent = sg.field || "";
            const srcEl = document.createElement("span");
            srcEl.className = "muted small";
            srcEl.textContent = sg.already_op ? t("Already bound to 1Password") : (sg.source_label || "");
            label.append(cb, nameEl, srcEl);
            fli.append(label);
            fieldsUl.append(fli);
          }
          li.append(fieldsUl);
          ul.append(li);
        }
        listBox.append(ul);
        listBox.hidden = false;
        actionsBox.hidden = false;
        setStatus(
          statusEl,
          selectable > 0
            ? t("Found %d matching connections. Review and apply the selected bindings.", matches.length)
            : t("Found %d matching connections (all suggested fields are already bound).", matches.length),
          "ok"
        );
      } catch {
        if (!signal.aborted) setStatus(statusEl, t("Could not scan 1Password vault."), "bad");
      } finally {
        if (!signal.aborted) scanBtn.disabled = false;
      }
    }, { signal });

    applyBtn.addEventListener("click", async () => {
      if (applyBtn.disabled) return;
      const bindings = {};
      for (const cb of listBox.querySelectorAll("input[type='checkbox'][data-op-discover-field]:checked")) {
        const k = cb.dataset.opDiscoverField;
        const v = cb.dataset.opDiscoverRef;
        if (k && v) bindings[k] = v;
      }
      if (!Object.keys(bindings).length) {
        setStatus(statusEl, t("Select at least one binding to apply."), "bad");
        return;
      }
      applyBtn.disabled = true;
      setStatus(statusEl, t("Saving selected 1Password bindings…"), "");
      try {
        const { login, response, data } = await fetchJSON("/settings/1password/bind-bulk", {
          method: "POST",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ bindings }),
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
        setStatus(statusEl, data?.error || t("Could not save selected bindings."), "bad");
      } catch {
        if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
      } finally {
        if (!signal.aborted) applyBtn.disabled = false;
      }
    }, { signal });
  };

  const initBinder = (details, signal) => {
    const group = (details.dataset.group || details.dataset.platform || "").trim();
    const form = details.closest("form");
    const vaultSel = details.querySelector("[data-op-vault]");
    const searchInput = details.querySelector("[data-op-search]");
    const itemSel = details.querySelector("[data-op-item]");
    const applyBtn = details.querySelector("[data-op-apply]");
    const preview = details.querySelector("[data-op-preview]");
    const exportBtn = details.querySelector("[data-op-export-group]");
    const statusEl = details.querySelector("[data-op-bind-status]");
    if (!group || !form || !vaultSel || !itemSel || !applyBtn || !preview) return;

    let vaultsLoaded = false;
    let searchTimer = 0;
    let itemSeq = 0;
    let fieldSeq = 0;
    let mapSelects = [];
    let exportConfirmTimer = 0;
    let exportArmed = false;

    signal.addEventListener("abort", () => {
      if (searchTimer) clearTimeout(searchTimer);
      if (exportConfirmTimer) clearTimeout(exportConfirmTimer);
    }, { once: true });

    const clearPreview = () => {
      mapSelects = [];
      applyBtn.disabled = true;
      preview.replaceChildren();
      preview.hidden = true;
    };

    const renderMapper = (data) => {
      const targetFields = Array.isArray(data?.target_fields) ? data.target_fields : [];
      const suggestions = Array.isArray(data?.suggestions) ? data.suggestions : [];
      const itemFields = (Array.isArray(data?.fields) ? data.fields : []).filter((f) => f && f.op_ref);
      const suggestedByField = new Map();
      for (const s of suggestions) {
        if (s.field && s.op_ref) suggestedByField.set(s.field, s.op_ref);
      }

      preview.replaceChildren();
      mapSelects = [];

      if (!itemFields.length || !targetFields.length) {
        const empty = document.createElement("p");
        empty.className = "muted small op-preview-empty";
        empty.textContent = t("No matching credential fields found on this item.");
        preview.append(empty);
        preview.hidden = false;
        applyBtn.disabled = true;
        return;
      }

      const list = document.createElement("div");
      list.className = "op-map-list";
      for (const targetField of targetFields) {
        const row = document.createElement("label");
        row.className = "op-map-row";
        const nameEl = document.createElement("code");
        nameEl.textContent = targetField;
        const sel = document.createElement("select");
        sel.dataset.opMapField = targetField;
        const noneOpt = document.createElement("option");
        noneOpt.value = "";
        noneOpt.textContent = t("Leave unchanged");
        sel.append(noneOpt);
        for (const f of itemFields) {
          const opt = document.createElement("option");
          opt.value = f.op_ref;
          const title = f.label || f.title || f.id;
          const prefix = f.section_title ? `${f.section_title} / ` : "";
          opt.textContent = `${prefix}${title} (${f.type || "text"})`;
          sel.append(opt);
        }
        if (suggestedByField.has(targetField)) {
          sel.value = suggestedByField.get(targetField);
        }
        row.append(nameEl, sel);
        list.append(row);
        mapSelects.push(sel);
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
        const qs = new URLSearchParams({ vault: vaultID, item: itemID, group });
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
        renderMapper(data);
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
        const qs = new URLSearchParams({ vault: vaultID, group });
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
      setStatus(statusEl, "", "");
      const res = await populateVaultSelect(vaultSel, signal, () => {
        void loadItems();
      });
      if (!res.ok) {
        vaultsLoaded = false;
        if (res.error) setStatus(statusEl, res.error, "bad");
      }
    };

    const applyBindings = () => {
      const selected = [];
      for (const sel of mapSelects) {
        if (sel.value && sel.dataset.opMapField) {
          selected.push({ field: sel.dataset.opMapField, op_ref: sel.value });
        }
      }
      if (!selected.length) {
        setStatus(statusEl, t("Choose at least one field mapping to apply."), "bad");
        return;
      }
      const methodEl = form.querySelector("[data-connection-method]");
      const panelHits = new Set();
      for (const s of selected) {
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
      for (const s of selected) {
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
        setStatus(statusEl, t("Applied 1 1Password binding. Save the form to use it."), "ok");
      } else if (applied > 1) {
        setStatus(statusEl, t("Applied %d 1Password bindings. Save the form to use them.", applied), "ok");
      } else {
        setStatus(statusEl, t("No fields matched the selected connection method."), "bad");
      }
    };

    if (exportBtn) {
      const idleLabel = exportBtn.textContent;
      exportBtn.addEventListener("click", async () => {
        if (exportBtn.disabled) return;
        if (!exportArmed) {
          exportArmed = true;
          exportBtn.textContent = t("Click again to confirm move");
          exportBtn.classList.add("danger");
          setStatus(statusEl, exportBtn.dataset.confirmMsg || t("Copy this connection's saved local secrets into the selected 1Password vault and replace them with op:// references?"), "");
          exportConfirmTimer = setTimeout(() => {
            exportArmed = false;
            exportBtn.textContent = idleLabel;
            exportBtn.classList.remove("danger");
          }, 6000);
          return;
        }
        exportArmed = false;
        if (exportConfirmTimer) clearTimeout(exportConfirmTimer);
        exportBtn.textContent = idleLabel;
        exportBtn.classList.remove("danger");
        exportBtn.disabled = true;
        setStatus(statusEl, t("Moving local secrets to 1Password…"), "");
        try {
          const { login, response, data } = await fetchJSON("/settings/1password/export-group", {
            method: "POST",
            headers: { Accept: "application/json", "Content-Type": "application/json" },
            body: JSON.stringify({ group, vault_id: vaultSel.value || "" }),
          }, signal);
          if (login) {
            signInRedirect();
            return;
          }
          if (signal.aborted) return;
          if (response.ok && data?.ok) {
            setStatus(statusEl, t("Moved %d secrets to 1Password and verified references. Applying settings…", Number(data.bound || 0)), "ok");
            setTimeout(() => location.reload(), 600);
            return;
          }
          setStatus(statusEl, data?.error || t("Could not move local secrets to 1Password."), "bad");
        } catch {
          if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
        } finally {
          if (!signal.aborted) exportBtn.disabled = false;
        }
      }, { signal });
    }

    details.addEventListener("toggle", () => {
      if (details.open) void loadVaults();
    }, { signal });
    if (details.open) void loadVaults();

    vaultSel.addEventListener("change", () => { void loadItems(); }, { signal });
    itemSel.addEventListener("change", () => { void loadFields(); }, { signal });
    searchInput?.addEventListener("input", () => {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        searchTimer = 0;
        void loadItems();
      }, 250);
    }, { signal });
    applyBtn.addEventListener("click", applyBindings, { signal });
  };

  const initCredSave = (scope, signal) => {
    const vaultSel = scope.querySelector("[data-op-cred-vault]");
    if (vaultSel) {
      let loaded = false;
      const load = () => {
        if (loaded) return;
        loaded = true;
        void populateVaultSelect(vaultSel, signal).then((res) => {
          if (!res.ok) loaded = false;
        });
      };
      vaultSel.addEventListener("focus", load, { signal });
      vaultSel.addEventListener("pointerdown", load, { signal });
    }
    for (const btn of scope.querySelectorAll("[data-op-save-cred]")) {
      const statusEl = btn.parentElement?.querySelector("[data-op-cred-status]");
      btn.addEventListener("click", async () => {
        if (btn.disabled) return;
        const url = btn.dataset.url;
        if (!url) return;
        btn.disabled = true;
        setStatus(statusEl, t("Saving to 1Password…"), "");
        try {
          const { login, response, data } = await fetchJSON(url, {
            method: "POST",
            headers: { Accept: "application/json", "Content-Type": "application/json" },
            body: JSON.stringify({
              scope_id: btn.dataset.scopeId || "",
              vault_id: vaultSel?.value || "",
            }),
          }, signal);
          if (login) {
            signInRedirect();
            return;
          }
          if (signal.aborted) return;
          if (response.ok && data?.ok) {
            setStatus(
              statusEl,
              data.created ? t("Saved new item in 1Password.") : t("Updated existing item in 1Password."),
              "ok"
            );
          } else {
            setStatus(statusEl, data?.error || t("Could not save test credentials to 1Password."), "bad");
          }
        } catch {
          if (!signal.aborted) setStatus(statusEl, t("Could not reach HuntDeck."), "bad");
        } finally {
          if (!signal.aborted) btn.disabled = false;
        }
      }, { signal });
    }
  };

  const init = (root, signal) => {
    const scope = root || document;
    const opCard = scope.querySelector("#acct-onepassword");
    if (opCard) initTestSyncVerify(opCard, signal);
    for (const discover of scope.querySelectorAll("[data-op-discover]")) {
      initDiscover(discover, signal);
    }
    for (const details of scope.querySelectorAll("[data-op-bind]")) {
      initBinder(details, signal);
    }
    initCredSave(scope, signal);
  };

  if (window.HuntDeck && typeof window.HuntDeck.onMount === "function") {
    window.HuntDeck.onMount(init);
  } else {
    init(document, new AbortController().signal);
  }
})();
