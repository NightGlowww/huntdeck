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
      const field = el.dataset.otpField || "";
      const platform = el.dataset.otpPlatform || "";

      let period = Math.max(1, Number(el.dataset.otpPeriod) || 30);
      let remaining = Math.max(1, Math.min(period, Number(el.dataset.otpRemaining) || period));
      let deadline = Date.now() + remaining * 1000;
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

      const refresh = async () => {
        if (refreshing || signal.aborted) return;
        refreshing = true;
        try {
          const params = new URLSearchParams();
          if (field) params.set("field", field);
          else if (platform) params.set("platform", platform);
          const res = await fetch(`/settings/totp?${params.toString()}`, {
            cache: "no-store",
            credentials: "same-origin",
            headers: { Accept: "application/json" },
            signal,
          });
          if (!res.ok) {
            nextRetryAt = Date.now() + 2000;
            return;
          }
          const data = await res.json();
          const items = Array.isArray(data?.items) ? data.items : [];
          const item =
            items.find((it) => (!field || it.field === field) && (!platform || it.platform === platform)) ||
            items[0];
          if (!item) {
            nextRetryAt = Date.now() + 2000;
            return;
          }
          const formatted = item.formatted || formatDigits(item.code);
          if (codeEl && formatted) codeEl.textContent = formatted;
          period = Math.max(1, Number(item.period) || 30);
          remaining = Math.max(1, Math.min(period, Number(item.remaining) || period));
          deadline = Date.now() + remaining * 1000;
          el.dataset.otpPeriod = String(period);
          el.dataset.otpRemaining = String(remaining);
          nextRetryAt = 0;
          render(remaining);
        } catch {
          if (!signal.aborted) nextRetryAt = Date.now() + 2000;
        } finally {
          refreshing = false;
        }
      };

      const tick = () => {
        const now = Date.now();
        const left = Math.max(0, Math.ceil((deadline - now) / 1000));
        render(left);
        if (left <= 0 && now >= nextRetryAt) {
          refresh();
        }
      };

      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          const digits = (codeEl?.textContent || "").replace(/\s+/g, "");
          if (!digits) return;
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
          if (!digits) return;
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
        clearTimeout(copyResetTimer);
        clearTimeout(fillResetTimer);
      }, { once: true });

      render(remaining);
      return { tick, refresh, isExpired: () => Date.now() >= deadline };
    });

    const interval = setInterval(() => {
      if (document.hidden) return;
      for (const st of states) st.tick();
    }, 1000);

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) return;
      for (const st of states) {
        st.tick();
        if (st.isExpired()) st.refresh();
      }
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
