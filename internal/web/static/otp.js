// Live 6-digit TOTP countdown, refresh, copy, and browser-fill widgets.
(() => {
  const copyText = async (text) => {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    if (!ok) throw new Error("copy failed");
  };

  const formatDigits = (code) => {
    const clean = String(code || "").replace(/\s+/g, "");
    return clean.length === 6 ? `${clean.slice(0, 3)} ${clean.slice(3)}` : clean;
  };

  const init = (root, signal) => {
    const scope = root || document;
    const widgets = [...scope.querySelectorAll("[data-otp-live]")];
    if (!widgets.length) return;

    const states = widgets.map((el) => {
      const codeEl = el.querySelector("[data-otp-code]");
      const timerEl = el.querySelector("[data-otp-timer]");
      const barEl = el.querySelector("[data-otp-bar]");
      const copyBtn = el.querySelector("[data-otp-copy]");
      const fillBtn = el.querySelector("[data-otp-fill]");
      const requestBtn = el.querySelector("[data-otp-request]");
      const feedback = el.querySelector("[data-otp-feedback]");
      const field = el.dataset.otpField || "";
      const platform = el.dataset.otpPlatform || "";

      let period = Math.max(1, Number(el.dataset.otpPeriod) || 30);
      let remaining = Math.max(1, Math.min(period, Number(el.dataset.otpRemaining) || period));
      let deadline = requestBtn ? 0 : Date.now() + remaining * 1000;
      let refreshing = false;
      let nextRetryAt = 0;
      let copyResetTimer = 0;
      let fillResetTimer = 0;

      const render = (left) => {
        if (timerEl) timerEl.textContent = `${left}s`;
        if (barEl) {
          const pct = Math.max(0, Math.min(100, (left / period) * 100));
          barEl.style.width = `${pct.toFixed(1)}%`;
        }
        el.classList.toggle("is-expiring", left <= 5);
      };

      const clear = () => {
        deadline = 0;
        if (codeEl) codeEl.textContent = "";
        if (requestBtn) {
          el.dataset.otpRemaining = "0";
          el.classList.remove("is-expiring");
          el.setAttribute("data-otp-idle", "");
          requestBtn.hidden = false;
        }
      };

      const refresh = async () => {
        if (refreshing || signal.aborted) return;
        refreshing = true;
        const started = Date.now();
        if (requestBtn) requestBtn.disabled = true;
        if (feedback) feedback.hidden = true;
        try {
          const params = new URLSearchParams();
          if (field) params.set("field", field);
          else if (platform) params.set("platform", platform);
          else return;
          const res = await fetch(`/settings/totp?${params.toString()}`, {
            cache: "no-store",
            credentials: "same-origin",
            headers: { Accept: "application/json" },
            signal,
          });
          if (!res.ok) throw new Error();
          const data = await res.json();
          if (signal.aborted) return;
          const item = data?.items?.find(it => (!field || it.field === field) && (!platform || it.platform === platform));
          if (!item || !/^[0-9]{6}$/.test(item.code)) throw new Error();
          period = Math.max(1, Number(item.period) || 30);
          remaining = Math.min(period, Number(item.remaining) || 0);
          // Never extend a remote code past its server window.
          const until = started + remaining * 1000;
          if (until <= Date.now()) throw new Error();
          deadline = until;
          if (codeEl) codeEl.textContent = item.formatted || formatDigits(item.code);
          if (requestBtn) {
            el.removeAttribute("data-otp-idle");
            requestBtn.hidden = true;
          }
          el.dataset.otpPeriod = String(period);
          el.dataset.otpRemaining = String(remaining);
          nextRetryAt = 0;
          render(Math.ceil((deadline - Date.now()) / 1000));
        } catch {
          if (signal.aborted) return;
          clear();
          if (requestBtn && feedback) {
            feedback.textContent = requestBtn.dataset.labelFailed;
            feedback.hidden = false;
          }
          nextRetryAt = Date.now() + 10000;
        } finally {
          refreshing = false;
          if (requestBtn) requestBtn.disabled = false;
        }
      };

      const tick = () => {
        if (requestBtn && deadline === 0) return;
        const now = Date.now();
        const left = Math.max(0, Math.ceil((deadline - now) / 1000));
        render(left);
        if (left <= 0) {
          clear();
          if (!requestBtn && now >= nextRetryAt && !document.hidden) void refresh();
        }
      };

      requestBtn?.addEventListener("click", () => {
        if (!deadline) void refresh();
      }, { signal });

      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          const digits = (codeEl?.textContent || "").replace(/\s+/g, "");
          if (!digits || Date.now() >= deadline) { tick(); return; }
          try {
            await copyText(digits);
          } catch {
            return;
          }
          copyBtn.dataset.copied = "1";
          const labelEl = copyBtn.querySelector("span") || copyBtn;
          const idleLabel = copyBtn.dataset.labelIdle || labelEl.textContent;
          if (copyBtn.dataset.labelCopied) labelEl.textContent = copyBtn.dataset.labelCopied;
          clearTimeout(copyResetTimer);
          copyResetTimer = setTimeout(() => {
            delete copyBtn.dataset.copied;
            labelEl.textContent = idleLabel;
          }, 1500);
        }, { signal });
        if (codeEl) {
          codeEl.addEventListener("click", () => {
            copyBtn.click();
          }, { signal });
        }
      }

      if (fillBtn) {
        fillBtn.addEventListener("click", async () => {
          const digits = (codeEl?.textContent || "").replace(/\s+/g, "");
          if (!digits || Date.now() >= deadline) { tick(); return; }
          fillBtn.disabled = true;
          try {
            window.dispatchEvent(new CustomEvent("huntdeck:vnc-paste", { detail: { text: digits } }));
            const res = await fetch("/settings/browser/clipboard", {
              method: "POST",
              credentials: "same-origin",
              cache: "no-store",
              headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
              },
              body: JSON.stringify({ text: digits }),
              signal,
            });
            if (res.ok) {
              fillBtn.dataset.filled = "1";
              clearTimeout(fillResetTimer);
              fillResetTimer = setTimeout(() => {
                delete fillBtn.dataset.filled;
              }, 1500);
            }
          } catch {
            // Browser may not be running or navigation aborted; ignore gracefully.
          } finally {
            if (!signal.aborted) fillBtn.disabled = false;
          }
        }, { signal });
      }

      signal.addEventListener("abort", () => {
        if (requestBtn) clear();
        clearTimeout(copyResetTimer);
        clearTimeout(fillResetTimer);
      }, { once: true });

      if (!requestBtn) render(remaining);
      return { tick };
    });

    const interval = setInterval(() => {
      for (const st of states) st.tick();
    }, 1000);

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) return;
      for (const st of states) st.tick();
    }, { signal });

    signal.addEventListener("abort", () => clearInterval(interval), { once: true });
  };

  if (window.HuntDeck && typeof window.HuntDeck.onMount === "function") {
    window.HuntDeck.onMount(init);
  } else {
    const ac = new AbortController();
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", () => init(document, ac.signal), { once: true });
    } else {
      init(document, ac.signal);
    }
  }
})();
