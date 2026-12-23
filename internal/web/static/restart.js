// Configuration forms keep drafts in the browser on failure. A saved change
// remains pending until the new runtime answers; login redirects are explicit.
(() => {
  const init = (root, signal) => {
    const request = async (url, options = {}, format = "json") => {
      const controller = new AbortController();
      const abort = () => controller.abort();
      signal.addEventListener("abort", abort, { once: true });
      const timeout = setTimeout(abort, 8000);
      try {
        const response = await fetch(url, { ...options, signal: controller.signal });
        if (response.redirected && new URL(response.url).pathname === "/login") return { response, login: true };
        const data = format === "text" ? await response.text() : await response.json();
        return { response, data };
      } finally {
        clearTimeout(timeout);
        signal.removeEventListener("abort", abort);
      }
    };
    const signIn = () => location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search + location.hash));
    const workbench = root.querySelector("[data-acct-workbench]");
    const picks = workbench ? [...workbench.querySelectorAll("[data-acct-pick]")] : [];
    const panels = workbench ? [...workbench.querySelectorAll(".acct-grid > .acct[id]")] : [];
    const selectCard = (key, { updateHash = false, focusCard = false } = {}) => {
      if (!workbench || !key) return false;
      const activePanel = panels.find(panel => panel.id === "acct-" + key);
      if (!activePanel) return false;
      for (const panel of panels) panel.hidden = panel !== activePanel;
      for (const pick of picks) {
        const active = pick.dataset.acctPick === key;
        pick.classList.toggle("on", active);
        if (active) {
          pick.setAttribute("aria-current", "true");
          const rail = pick.closest(".acct-rail");
          if (rail && rail.scrollWidth > rail.clientWidth) {
            const left = pick.offsetLeft - rail.offsetLeft;
            const right = left + pick.offsetWidth;
            if (left < rail.scrollLeft) rail.scrollLeft = Math.max(0, left - 8);
            else if (right > rail.scrollLeft + rail.clientWidth) rail.scrollLeft = right - rail.clientWidth + 8;
          }
        } else {
          pick.removeAttribute("aria-current");
        }
      }
      if (updateHash) history.replaceState(history.state, "", location.pathname + location.search + "#acct-" + encodeURIComponent(key));
      if (focusCard) {
        if (!activePanel.hasAttribute("tabindex")) activePanel.setAttribute("tabindex", "-1");
        activePanel.focus({ preventScroll: true });
      }
      return true;
    };
    const keyFromHash = (rawHash = location.hash) => {
      if (!rawHash || rawHash === "#") return "";
      let id;
      try { id = decodeURIComponent(rawHash.slice(1)); } catch { return ""; }
      if (!id) return "";
      const target = document.getElementById(id);
      const card = target?.closest(".acct-grid > .acct[id]");
      if (!card || !workbench?.contains(card)) return "";
      return card.id.slice("acct-".length);
    };
    if (workbench && panels.length) {
      workbench.classList.add("is-ready");
      const initialKey = keyFromHash()
        || panels.find(panel => panel.querySelector(".acct-field.invalid"))?.id.slice("acct-".length)
        || panels.find(panel => panel.dataset.configState === "Needs attention" || panel.querySelector("[data-connection-state].failed"))?.id.slice("acct-".length)
        || panels[0].id.slice("acct-".length);
      selectCard(initialKey);
      for (const pick of picks) {
        pick.addEventListener("click", event => {
          if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          selectCard(pick.dataset.acctPick, { updateHash: true, focusCard: true });
        }, { signal });
      }
      window.addEventListener("hashchange", () => {
        const key = keyFromHash();
        if (key) selectCard(key);
      }, { signal });
    }
    root.addEventListener("click", event => {
      if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = event.target.closest?.(".signin-why a");
      if (!link) return;
      const destination = new URL(link.href, location.href);
      if (destination.origin !== location.origin || destination.pathname !== location.pathname || destination.searchParams.get("tab") !== new URLSearchParams(location.search).get("tab")) return;
      let target;
      try { target = document.getElementById(decodeURIComponent(destination.hash.slice(1))); } catch { return; }
      if (!target) return;
      const targetCard = target.closest(".acct-grid > .acct[id]");
      if (target.matches(".acct-grid > .acct[id]") && workbench?.contains(target)) {
        event.preventDefault(); event.stopPropagation();
        selectCard(target.id.slice("acct-".length), { updateHash: true, focusCard: true });
        target.scrollIntoView({ block: "nearest", behavior: "instant" });
        return;
      }
      if (!target.matches(".acct-input input, .acct-input select, .acct-input textarea")) return;
      event.preventDefault(); event.stopPropagation();
      if (targetCard && workbench?.contains(targetCard)) selectCard(targetCard.id.slice("acct-".length));
      for (let parent = target.parentElement; parent; parent = parent.parentElement) {
        if (parent.tagName === "DETAILS") parent.open = true;
        if (parent.hasAttribute("data-connection-panel") || parent.hasAttribute("data-totp-panel")) { parent.hidden = false; for (const field of parent.querySelectorAll("input, select, textarea, button")) field.disabled = false; }
      }
      history.replaceState(history.state, "", location.pathname + location.search + destination.hash);
      target.scrollIntoView({ block: "center", behavior: "instant" }); target.focus({ preventScroll: true });
    }, { capture: true, signal });
    for (const button of root.querySelectorAll("[data-config-reload]")) button.addEventListener("click", () => location.reload(), { signal });
    for (const form of root.querySelectorAll("form[data-config-form]")) {
      if (form.hasAttribute("data-config-locked")) continue;
      const method = form.querySelector("[data-connection-method]");
      const updateMethod = () => {
        const note = form.querySelector("[data-method-change-note]");
        if (note) note.hidden = method?.value === method?.dataset.currentMethod;
        for (const panel of form.querySelectorAll("[data-connection-panel]")) {
          const active = panel.dataset.connectionPanel === method?.value;
          panel.hidden = !active;
          for (const field of panel.querySelectorAll("input, select, textarea, button")) field.disabled = !active;
        }
        const totpPanel = form.querySelector("[data-totp-panel]");
        if (totpPanel) {
          const hideTOTP = method?.value === "public";
          totpPanel.hidden = hideTOTP;
          for (const field of totpPanel.querySelectorAll("input, select, textarea, button")) field.disabled = hideTOTP;
        }
      };
      if (method) { updateMethod(); method.addEventListener("change", updateMethod, { signal }); }
      const provider = form.elements.namedItem("HUNTDECK_DECISION_PROVIDER") || form.elements.namedItem("HUNTDECK_1PASSWORD_PROVIDER");
      const updateProvider = () => {
        for (const field of form.querySelectorAll("[data-configuration-provider]")) {
          field.hidden = field.dataset.configurationProvider !== provider?.value;
          for (const input of field.querySelectorAll("input, select, textarea")) input.disabled = field.hidden;
        }
      };
      if (provider) { updateProvider(); provider.addEventListener("change", updateProvider, { signal }); }
      for (const editor of form.querySelectorAll("[data-sources-editor]")) {
        const box = editor.closest(".acct-input");
        const textarea = box?.querySelector('textarea[name="HUNTDECK_SOURCES"]');
        const head = editor.querySelector("[data-sources-head]");
        const rowsEl = editor.querySelector("[data-sources-rows]");
        const emptyEl = editor.querySelector("[data-sources-empty]");
        const addBtn = editor.querySelector("[data-sources-add]");
        const modeBtn = editor.querySelector("[data-sources-mode]");
        if (!textarea || !rowsEl) continue;
        let plainMode = false;
        const parseSources = raw => String(raw || "").trim().split(/\s+/).filter(Boolean).map(token => {
          const idx = token.indexOf("=");
          return idx >= 0 ? { name: token.slice(0, idx), loc: token.slice(idx + 1) } : { name: token, loc: "" };
        });
        const updateEmptyState = () => {
          const hasRows = rowsEl.children.length > 0;
          if (head) head.hidden = !hasRows;
          if (emptyEl) emptyEl.hidden = hasRows;
        };
        const syncToTextarea = () => {
          const lines = [...rowsEl.querySelectorAll(".src-row")].map(row => {
            const name = row.querySelector("[data-src-name]").value.trim();
            const loc = row.querySelector("[data-src-loc]").value.trim();
            if (!name && !loc) return "";
            return loc ? `${name}=${loc}` : name;
          }).filter(Boolean);
          textarea.value = lines.join("\n");
        };
        const appendRow = (item = { name: "", loc: "" }) => {
          const row = document.createElement("div");
          row.className = "src-row";
          const nameInput = document.createElement("input");
          nameInput.type = "text";
          nameInput.className = "src-name";
          nameInput.dataset.srcName = "";
          nameInput.autocomplete = "off";
          nameInput.spellcheck = false;
          nameInput.placeholder = editor.dataset.placeholderName || "";
          nameInput.setAttribute("aria-label", editor.dataset.labelName || "");
          nameInput.value = item.name || "";
          const locInput = document.createElement("input");
          locInput.type = "text";
          locInput.className = "src-loc";
          locInput.dataset.srcLoc = "";
          locInput.autocomplete = "off";
          locInput.spellcheck = false;
          locInput.placeholder = editor.dataset.placeholderLocation || "";
          locInput.setAttribute("aria-label", editor.dataset.labelLocation || "");
          locInput.value = item.loc || "";
          const rmBtn = document.createElement("button");
          rmBtn.type = "button";
          rmBtn.className = "ghost small danger src-rm";
          rmBtn.dataset.srcRemove = "";
          rmBtn.textContent = editor.dataset.labelRemove || "";
          nameInput.addEventListener("input", syncToTextarea);
          locInput.addEventListener("input", syncToTextarea);
          rmBtn.addEventListener("click", () => {
            row.remove();
            updateEmptyState();
            syncToTextarea();
          });
          row.append(nameInput, locInput, rmBtn);
          rowsEl.append(row);
          updateEmptyState();
          return nameInput;
        };
        const renderRows = items => {
          rowsEl.replaceChildren();
          for (const item of items) appendRow(item);
          updateEmptyState();
        };
        const setMode = plain => {
          if (plain) {
            syncToTextarea();
            plainMode = true;
            rowsEl.hidden = true;
            if (head) head.hidden = true;
            if (emptyEl) emptyEl.hidden = true;
            textarea.hidden = false;
            if (modeBtn) modeBtn.textContent = editor.dataset.modeRows || "";
          } else {
            plainMode = false;
            textarea.hidden = true;
            rowsEl.hidden = false;
            renderRows(parseSources(textarea.value));
            if (modeBtn) modeBtn.textContent = editor.dataset.modeText || "";
          }
        };
        editor._syncSources = () => { if (!plainMode) syncToTextarea(); };
        editor.hidden = false;
        setMode(false);
        addBtn?.addEventListener("click", () => {
          if (plainMode) setMode(false);
          const input = appendRow();
          input.focus();
        }, { signal });
        modeBtn?.addEventListener("click", () => {
          setMode(!plainMode);
        }, { signal });
      }
      for (const group of form.querySelectorAll("[data-ival-presets]")) {
        const input = document.getElementById(group.dataset.ivalPresets);
        if (!input) continue;
        const picks = [...group.querySelectorAll("[data-ival-pick]")];
        const syncPresets = () => {
          const cur = (input.value.trim() || group.dataset.default || "").toLowerCase();
          for (const btn of picks) {
            const on = btn.dataset.ivalPick.toLowerCase() === cur;
            btn.classList.toggle("on", on);
            btn.setAttribute("aria-pressed", on ? "true" : "false");
          }
        };
        syncPresets();
        input.addEventListener("input", syncPresets, { signal });
        for (const btn of picks) {
          btn.addEventListener("click", () => {
            input.value = btn.dataset.ivalPick;
            syncPresets();
            input.dispatchEvent(new Event("input", { bubbles: true }));
          }, { signal });
        }
      }
      form.addEventListener("submit", async event => {
        event.preventDefault();
        if (form.getAttribute("aria-busy") === "true" || form.hasAttribute("data-config-locked")) return;
        const feedback = form.querySelector("[data-config-feedback]");
        if (!feedback) return;
        for (const editor of form.querySelectorAll("[data-sources-editor]")) editor._syncSources?.();
        const body = new URLSearchParams(new FormData(form));
        if (event.submitter?.name) body.append(event.submitter.name, event.submitter.value);
        const controls = [...form.elements].map(el => [el, el.disabled]);
        const messages = {
          required: feedback.dataset.msgRequired, method: feedback.dataset.msgMethod, field: feedback.dataset.msgField, number: feedback.dataset.msgNumber,
          totp: feedback.dataset.msgTotp, password: feedback.dataset.msgPassword,
          password_match: feedback.dataset.msgPasswordMatch, pair: feedback.dataset.msgPair,
          timezone: feedback.dataset.msgTimezone, url: feedback.dataset.msgUrl,
          op_ref: feedback.dataset.msgOpRef, op_password: feedback.dataset.msgOpPassword
        };
        form.querySelectorAll(".acct-field.invalid").forEach(field => field.classList.remove("invalid"));
        form.querySelectorAll("[aria-invalid]").forEach(field => field.removeAttribute("aria-invalid"));
        form.querySelectorAll("[data-field-error]").forEach(error => { error.hidden = true; error.textContent = ""; });
        form.setAttribute("aria-busy", "true");
        for (const [el] of controls) el.disabled = true;
        feedback.hidden = false;
        feedback.classList.remove("bad");
        feedback.textContent = feedback.dataset.msgSaving;
        let firstInvalid, storageBlocked = false;
        try {
          const reply = await request(form.action, {
            method: "POST", credentials: "same-origin", cache: "no-store",
            headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" }, body
          });
          if (reply.login) { signIn(); return; }
          const result = reply.data;
          if (reply.response.ok && result.redirect) {
            const target = new URL(result.redirect, location.href);
            if (target.origin !== location.origin) throw new Error("Invalid destination");
            location.assign(target.href);
            return;
          }
          feedback.classList.add("bad");
          storageBlocked = result.error === "storage";
          feedback.textContent = storageBlocked ? feedback.dataset.msgStorage : result.error === "validation" ? feedback.dataset.msgInvalid : result.error === "verification" ? feedback.dataset.msgVerification : feedback.dataset.msgFailed;
          for (const [name, kind] of Object.entries(result.fields || {})) {
            const field = controls.map(([el]) => el).find(el => el.name === name && el.type !== "hidden");
            const wrapper = field?.closest(".acct-field");
            if (!wrapper) continue;
            wrapper.classList.add("invalid");
            for (let parent = wrapper.parentElement; parent && parent !== form; parent = parent.parentElement) if (parent.tagName === "DETAILS") parent.open = true;
            field.setAttribute("aria-invalid", "true");
            const error = wrapper.querySelector("[data-field-error]");
            if (error) {
              error.hidden = false;
              error.textContent = messages[kind] || messages.field;
              field.setAttribute("aria-describedby", error.id);
            }
            firstInvalid ||= field;
          }
        } catch {
          if (!signal.aborted) {
            feedback.classList.add("bad");
            feedback.textContent = feedback.dataset.msgUnconfirmed;
          }
        } finally {
          form.removeAttribute("aria-busy");
          for (const [el, disabled] of controls) el.disabled = storageBlocked || disabled;
          if (storageBlocked) {
            form.setAttribute("data-config-locked", "");
            const recovery = form.parentElement.querySelector("[data-config-recovery]");
            if (recovery) recovery.hidden = false;
          }
          if (firstInvalid?.hidden && firstInvalid.name === "HUNTDECK_SOURCES") {
            firstInvalid.closest(".acct-input")?.querySelector(".src-row input")?.focus();
          } else {
            firstInvalid?.focus();
          }
        }
      }, { signal });
    }

    // Refresh status only: never replace an in-progress form or its draft.
    try {
      const focused = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (focused?.matches(".acct-input input, .acct-input select, .acct-input textarea")) focused.focus({ preventScroll: true });
    } catch { /* A malformed fragment has no configuration meaning. */ }
    const cards = [...root.querySelectorAll(".acct[data-config-state]")];
    let statusTimer = 0, statusChecks = 0;
    const refreshConnections = async (manual = false) => {
      if (signal.aborted) return;
      if (manual) statusChecks = 0;
      try {
        const reply = await request(location.pathname + location.search, { cache: "no-store", credentials: "same-origin" }, "text");
        if (reply.login) { signIn(); return; }
        if (!reply.response.ok) throw new Error("Unavailable");
        const page = new DOMParser().parseFromString(reply.data, "text/html");
        for (const card of cards) {
          const updated = page.getElementById(card.id);
          if (!updated) continue;
          card.dataset.configState = updated.dataset.configState;
          const label = card.querySelector("[data-connection-state]");
          const nextLabel = updated.querySelector("[data-connection-state]");
          if (label && nextLabel) {
            label.className = nextLabel.className;
            label.textContent = nextLabel.textContent;
            if (nextLabel.dataset.verifying) label.dataset.verifying = nextLabel.dataset.verifying;
            else delete label.dataset.verifying;
            const railState = workbench?.querySelector(`[data-rail-state="${CSS.escape(card.id.slice("acct-".length))}"]`);
            if (railState) {
              railState.className = nextLabel.className;
              railState.textContent = nextLabel.textContent;
              if (nextLabel.dataset.verifying) railState.dataset.verifying = nextLabel.dataset.verifying;
              else delete railState.dataset.verifying;
            }
          }
          const detail = card.querySelector("[data-config-signin]");
          const nextDetail = updated.querySelector("[data-config-signin]");
          if (detail && nextDetail) { detail.hidden = nextDetail.hidden; detail.innerHTML = nextDetail.innerHTML; }
        }
      } catch { /* The existing status remains unknown until a read succeeds. */ }
      statusChecks++;
      const waiting = cards.filter(card => card.dataset.configState === "Waiting for verification");
      if (waiting.length && statusChecks < 8 && !signal.aborted) statusTimer = setTimeout(() => refreshConnections(), 3000);
      else if (waiting.length) for (const card of waiting) {
        const message = card.querySelector("[data-connection-message]");
        if (message) message.textContent = message.dataset.slowMessage;
      }
    };
    for (const button of root.querySelectorAll("[data-connection-refresh]")) button.addEventListener("click", () => {
      clearTimeout(statusTimer);
      refreshConnections(true);
    }, { signal });
    if (cards.some(card => card.dataset.configState === "Waiting for verification")) statusTimer = setTimeout(() => refreshConnections(), 3000);
    signal.addEventListener("abort", () => clearTimeout(statusTimer), { once: true });

    const bar = root.querySelector("[data-restart]");
    if (!bar) return;
    const message = bar.querySelector("[data-restart-message]");
    const restartNow = bar.querySelector("[data-restart-now]");
    const retry = bar.querySelector("[data-restart-retry]");
    let waitText = (restartNow && !restartNow.hidden && message.textContent) || bar.dataset.waitMessage;
    let timer = 0, failedChecks = 0, applyingChecks = 0;
    const next = () => { if (!signal.aborted) timer = setTimeout(check, 3000); };
    const formatWait = state => {
      const list = Array.isArray(state.platforms) ? state.platforms : Array.isArray(state.waiting_platforms) ? state.waiting_platforms : null;
      if (list) {
        waitText = list.length ? `${bar.dataset.waitMessage} ${list.join(" · ")}` : bar.dataset.waitMessage;
      }
      return waitText;
    };
    async function check() {
      if (signal.aborted) return;
      try {
        const reply = await request("/settings/restart", { cache: "no-store", headers: { Accept: "application/json" } });
        if (reply.login) { signIn(); return; }
        if (!reply.response.ok) throw new Error("Unavailable");
        const state = reply.data;
        failedChecks = 0;
        if (!state.pending) {
          const target = new URL(location.href);
          target.searchParams.delete("msg");
          location.replace(target.pathname + target.search + target.hash);
          return;
        }
        applyingChecks = state.waiting ? 0 : applyingChecks + 1;
        if (restartNow) restartNow.hidden = !state.waiting;
        if (state.waiting) retry.hidden = true;
        message.textContent = state.waiting ? formatWait(state) : bar.dataset.applyingMessage;
        if (applyingChecks >= 10) { message.textContent = bar.dataset.slowMessage; retry.hidden = false; }
        else next();
      } catch {
        if (signal.aborted) return;
        failedChecks++;
        if (failedChecks >= 3) {
          if (restartNow) restartNow.hidden = true;
          message.textContent = bar.dataset.unreachableMessage;
          retry.hidden = false;
        } else next();
      }
    }
    retry.addEventListener("click", () => {
      retry.hidden = true;
      failedChecks = 0;
      applyingChecks = 0;
      if (restartNow) restartNow.hidden = true;
      message.textContent = bar.dataset.applyingMessage;
      check();
    }, { signal });
    timer = setTimeout(check, 2000);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
  };
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
