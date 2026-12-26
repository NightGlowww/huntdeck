(() => {
  const copyText = async (text) => {
    const value = String(text ?? "");
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(value);
        return true;
      } catch {
        // Fall through to execCommand fallback for non-HTTPS local origins.
      }
    }
    const ta = document.createElement("textarea");
    ta.value = value;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  };

  const signInRedirect = () => {
    location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search + location.hash));
  };

  const fetchJSON = async (url, options, signal) => {
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(onAbort, 12000);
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

  const initTOTPField = (input, signal) => {
    const field = input.closest(".acct-field");
    if (!field) return;
    const pickBtn = field.querySelector("[data-totp-qr-pick]");
    const fileInput = field.querySelector("[data-totp-qr-file]");
    const preview = field.querySelector("[data-totp-preview]");
    const statusEl = field.querySelector("[data-totp-parse-status]");
    const clearBox = field.querySelector('input[name^="clear_"]');
    const existingLive = field.querySelector(".otp-live[data-otp-live]");

    let reqSeq = 0;
    let debounceTimer = 0;
    let countdownTimer = 0;
    let copyResetTimer = 0;

    const stopTimers = () => {
      if (debounceTimer) {
        clearTimeout(debounceTimer);
        debounceTimer = 0;
      }
      if (countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = 0;
      }
    };

    signal.addEventListener("abort", () => {
      stopTimers();
      if (copyResetTimer) {
        clearTimeout(copyResetTimer);
        copyResetTimer = 0;
      }
    }, { once: true });

    const setStatus = (msg, isError) => {
      if (!statusEl) return;
      const text = msg || "";
      statusEl.textContent = text;
      statusEl.classList.toggle("acct-error", Boolean(isError));
      statusEl.hidden = !text;
    };

    const clearPreview = () => {
      if (countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = 0;
      }
      if (copyResetTimer) {
        clearTimeout(copyResetTimer);
        copyResetTimer = 0;
      }
      if (preview) {
        delete preview.dataset.otpExpiring;
        preview.replaceChildren();
        preview.hidden = true;
      }
      if (existingLive && !input.value.trim()) {
        existingLive.hidden = false;
      }
    };

    const renderPreview = (reply, seq) => {
      if (!preview) return;
      if (countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = 0;
      }
      if (copyResetTimer) {
        clearTimeout(copyResetTimer);
        copyResetTimer = 0;
      }
      const period = Number(reply.period) > 0 ? Number(reply.period) : 30;
      const initialRemaining = Number(reply.remaining) > 0 ? Number(reply.remaining) : period;
      const expiresAt = Date.now() + initialRemaining * 1000;

      const metaEl = document.createElement("span");
      metaEl.className = "otp-meta";
      const meta = [reply.issuer, reply.account].filter(Boolean).join(": ");
      const baseLabel = preview.dataset.labelPreview || "";
      metaEl.textContent = meta ? (baseLabel ? `${baseLabel} · ${meta}` : meta) : baseLabel;

      const codeEl = document.createElement("code");
      codeEl.className = "otp-code";
      codeEl.textContent = reply.formatted || reply.code || "";

      const timerEl = document.createElement("span");
      timerEl.className = "otp-timer";
      timerEl.textContent = `${initialRemaining}s`;

      const track = document.createElement("span");
      track.className = "otp-track";
      track.setAttribute("aria-hidden", "true");
      const bar = document.createElement("i");
      bar.className = "otp-bar";
      bar.style.width = `${Math.max(0, Math.min(100, (initialRemaining / period) * 100)).toFixed(1)}%`;
      track.append(bar);

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "secondary small otp-copy";
      const idleLabel = preview.dataset.labelCopy || "";
      const copiedLabel = preview.dataset.labelCopied || idleLabel;
      copyBtn.textContent = idleLabel;
      copyBtn.addEventListener("click", async () => {
        const ok = await copyText(reply.code || "");
        if (!ok || signal.aborted) return;
        copyBtn.dataset.copied = "1";
        copyBtn.textContent = copiedLabel;
        if (copyResetTimer) clearTimeout(copyResetTimer);
        copyResetTimer = setTimeout(() => {
          if (signal.aborted) return;
          delete copyBtn.dataset.copied;
          copyBtn.textContent = idleLabel;
        }, 1500);
      }, { signal });

      preview.dataset.otpExpiring = initialRemaining <= 5 ? "1" : "0";
      preview.replaceChildren(metaEl, codeEl, timerEl, track, copyBtn);
      preview.hidden = false;

      if (existingLive) existingLive.hidden = true;

      countdownTimer = setInterval(() => {
        if (signal.aborted || !document.body.contains(input) || !input.value.trim()) {
          clearPreview();
          return;
        }
        const rem = Math.ceil((expiresAt - Date.now()) / 1000);
        if (rem <= 0) {
          clearInterval(countdownTimer);
          countdownTimer = 0;
          if (seq === reqSeq) {
            void parseText(input.value, { silentStatus: true });
          }
          return;
        }
        preview.dataset.otpExpiring = rem <= 5 ? "1" : "0";
        timerEl.textContent = `${rem}s`;
        bar.style.width = `${Math.max(0, Math.min(100, (rem / period) * 100)).toFixed(1)}%`;
      }, 500);
    };

    const applySuccess = (reply, seq) => {
      if (reply.secret && input.value !== reply.secret) {
        input.value = reply.secret;
      }
      if (clearBox) clearBox.checked = false;
      setStatus("", false);
      renderPreview(reply, seq);
    };

    const parseText = async (raw, { silentStatus = false } = {}) => {
      const text = String(raw || "").trim();
      if (!text || text.startsWith("op://")) {
        reqSeq++;
        clearPreview();
        setStatus("", false);
        return;
      }
      if (input.disabled) return;
      const seq = ++reqSeq;
      if (!silentStatus) {
        setStatus("", false);
      }
      try {
        const { login, response, data } = await fetchJSON("/settings/totp/parse", {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ text }),
        }, signal);
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted || seq !== reqSeq) return;
        if (!response.ok || !data?.secret) {
          clearPreview();
          setStatus(data?.error || statusEl?.dataset.msgError || "", true);
          return;
        }
        applySuccess(data, seq);
      } catch {
        if (signal.aborted || seq !== reqSeq) return;
        clearPreview();
        setStatus(statusEl?.dataset.msgError || "", true);
      }
    };

    const parseImage = async (file) => {
      if (!file || input.disabled) return;
      if (debounceTimer) {
        clearTimeout(debounceTimer);
        debounceTimer = 0;
      }
      const seq = ++reqSeq;
      setStatus(statusEl?.dataset.msgParsing || "", false);
      const form = new FormData();
      form.append("image", file);
      try {
        const { login, response, data } = await fetchJSON("/settings/totp/parse", {
          method: "POST",
          headers: { Accept: "application/json" },
          body: form,
        }, signal);
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted || seq !== reqSeq) return;
        if (!response.ok || !data?.secret) {
          clearPreview();
          setStatus(data?.error || statusEl?.dataset.msgError || "", true);
          return;
        }
        applySuccess(data, seq);
      } catch {
        if (signal.aborted || seq !== reqSeq) return;
        clearPreview();
        setStatus(statusEl?.dataset.msgError || "", true);
      }
    };

    input.addEventListener("input", () => {
      if (debounceTimer) {
        clearTimeout(debounceTimer);
        debounceTimer = 0;
      }
      // A 1Password binding is validated at save time. Cancel an older
      // preview immediately so it cannot replace the new reference.
      if (!input.value.trim() || input.value.trim().startsWith("op://")) {
        reqSeq++;
        clearPreview();
        setStatus("", false);
        return;
      }
      debounceTimer = setTimeout(() => {
        debounceTimer = 0;
        void parseText(input.value);
      }, 350);
    }, { signal });

    input.addEventListener("paste", (event) => {
      const cd = event.clipboardData;
      if (!cd) return;
      let imageFile = null;
      if (cd.items) {
        for (const item of cd.items) {
          if (item.kind === "file" && item.type.startsWith("image/")) {
            imageFile = item.getAsFile();
            break;
          }
        }
      }
      if (!imageFile && cd.files && cd.files.length) {
        for (const file of cd.files) {
          if (file.type.startsWith("image/")) {
            imageFile = file;
            break;
          }
        }
      }
      if (imageFile) {
        event.preventDefault();
        void parseImage(imageFile);
        return;
      }
      const text = cd.getData("text");
      if (text && text.trim()) {
        if (debounceTimer) {
          clearTimeout(debounceTimer);
          debounceTimer = 0;
        }
        debounceTimer = setTimeout(() => {
          debounceTimer = 0;
          void parseText(input.value.trim() || text);
        }, 0);
      }
    }, { signal });

    if (pickBtn && fileInput) {
      pickBtn.addEventListener("click", () => {
        if (input.disabled || pickBtn.disabled) return;
        fileInput.value = "";
        fileInput.click();
      }, { signal });

      fileInput.addEventListener("change", () => {
        const file = fileInput.files?.[0];
        if (file) void parseImage(file);
      }, { signal });
    }

    const hasFileTransfer = (dt) => dt && Array.from(dt.types || []).includes("Files");

    field.addEventListener("dragenter", (event) => {
      if (input.disabled || !hasFileTransfer(event.dataTransfer)) return;
      event.preventDefault();
      field.classList.add("is-dragover");
    }, { signal });

    field.addEventListener("dragover", (event) => {
      if (input.disabled || !hasFileTransfer(event.dataTransfer)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
      field.classList.add("is-dragover");
    }, { signal });

    field.addEventListener("dragleave", (event) => {
      if (!field.contains(event.relatedTarget)) {
        field.classList.remove("is-dragover");
      }
    }, { signal });

    field.addEventListener("drop", (event) => {
      field.classList.remove("is-dragover");
      if (input.disabled) return;
      const files = event.dataTransfer?.files;
      if (!files || !files.length) return;
      const imageFile = Array.from(files).find((f) =>
        f.type.startsWith("image/") || /\.(png|jpe?g|webp)$/i.test(f.name)
      );
      if (!imageFile) return;
      event.preventDefault();
      void parseImage(imageFile);
    }, { signal });
  };

  const initAccountNotes = (box, signal) => {
    const platform = (box.dataset.platform || "").trim();
    if (!platform) return;

    const textarea = box.querySelector("[data-acct-notes-text]");
    const badge = box.querySelector("[data-acct-notes-badge]");
    const statusEl = box.querySelector("[data-acct-notes-status]");
    const saveBtn = box.querySelector("[data-acct-notes-save]");
    const copyBtn = box.querySelector("[data-acct-notes-copy]");
    const clearBtn = box.querySelector("[data-acct-notes-clear]");
    if (!textarea) return;

    let loaded = false;
    let inFlight = false;
    let copyTimer = 0;

    signal.addEventListener("abort", () => {
      if (copyTimer) {
        clearTimeout(copyTimer);
        copyTimer = 0;
      }
    }, { once: true });

    const setStatus = (msg, isError) => {
      if (!statusEl) return;
      statusEl.textContent = msg || "";
      statusEl.classList.toggle("acct-error", Boolean(isError));
    };

    const setBadge = (hasNote) => {
      box.dataset.hasNote = hasNote ? "1" : "0";
      if (!badge) return;
      badge.classList.toggle("ok", hasNote);
      badge.textContent = hasNote ? (badge.dataset.labelSaved || "") : (badge.dataset.labelEmpty || "");
    };

    const setBusy = (busy) => {
      inFlight = busy;
      if (saveBtn) saveBtn.disabled = busy;
      if (clearBtn) clearBtn.disabled = busy;
    };

    const loadNotes = async () => {
      if (inFlight) return;
      setBusy(true);
      setStatus(statusEl?.dataset.msgLoading, false);
      try {
        const { login, response, data } = await fetchJSON(
          `/settings/account-notes?platform=${encodeURIComponent(platform)}`,
          { method: "GET", headers: { Accept: "application/json" } },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted) return;
        if (!response.ok || !data) {
          setStatus(data?.error || statusEl?.dataset.msgError, true);
          return;
        }
        textarea.value = data.note || "";
        loaded = true;
        setBadge(Boolean(data.has_note));
        setStatus("", false);
      } catch {
        if (!signal.aborted) {
          setStatus(statusEl?.dataset.msgError, true);
        }
      } finally {
        if (!signal.aborted) setBusy(false);
      }
    };

    const saveNotes = async (noteValue, cleared) => {
      if (inFlight) return;
      setBusy(true);
      setStatus(statusEl?.dataset.msgSaving, false);
      try {
        const { login, response, data } = await fetchJSON(
          "/settings/account-notes",
          {
            method: "POST",
            headers: {
              Accept: "application/json",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ platform, note: noteValue }),
          },
          signal
        );
        if (login) {
          signInRedirect();
          return;
        }
        if (signal.aborted) return;
        if (!response.ok || !data) {
          setStatus(data?.error || statusEl?.dataset.msgError, true);
          return;
        }
        loaded = true;
        const hasNote = Boolean(data.has_note);
        setBadge(hasNote);
        if (!hasNote && cleared) {
          textarea.value = "";
        }
        setStatus(hasNote ? statusEl?.dataset.msgSaved : statusEl?.dataset.msgCleared, false);
      } catch {
        if (!signal.aborted) {
          setStatus(statusEl?.dataset.msgError, true);
        }
      } finally {
        if (!signal.aborted) setBusy(false);
      }
    };

    box.addEventListener("toggle", () => {
      if (box.open && !loaded) {
        void loadNotes();
      }
    }, { signal });

    if (box.open && !loaded) {
      void loadNotes();
    }

    saveBtn?.addEventListener("click", () => {
      void saveNotes(textarea.value, false);
    }, { signal });

    clearBtn?.addEventListener("click", () => {
      textarea.value = "";
      void saveNotes("", true);
    }, { signal });

    copyBtn?.addEventListener("click", async () => {
      const ok = await copyText(textarea.value);
      if (!ok || signal.aborted) return;
      const idle = copyBtn.dataset.labelIdle || "";
      const copied = copyBtn.dataset.labelCopied || idle;
      copyBtn.textContent = copied;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        if (!signal.aborted) copyBtn.textContent = idle;
      }, 1500);
    }, { signal });
  };

  const init = (root, signal) => {
    const scope = root || document;
    for (const input of scope.querySelectorAll("[data-totp-input]")) {
      initTOTPField(input, signal);
    }
    for (const box of scope.querySelectorAll("[data-acct-notes]")) {
      initAccountNotes(box, signal);
    }
  };

  if (window.HuntDeck && typeof window.HuntDeck.onMount === "function") {
    window.HuntDeck.onMount(init);
  } else {
    init(document, new AbortController().signal);
  }
})();
