// Check the draft before a native form submit can replace the other rows.
// The scheduler remains authoritative. Keep its compound durations (1h30m)
// and zero/off spellings usable alongside the short examples in the UI.
(() => {
  const units = { m: "minute", h: "hour", d: "day" };
  const seconds = { h: 3600, m: 60, s: 1, ms: 1e-3, us: 1e-6, "µs": 1e-6, "μs": 1e-6, ns: 1e-9 };
  const duration = raw => {
    const s = raw.trim().toLowerCase();
    if (["", "off", "none", "never", "0", "+0", "-0"].includes(s)) return 0;
    if (/^\+?\d+d$/.test(s)) return Number(s.slice(0, -1)) * 86400;
    const part = /(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)/gy;
    let total = 0, pos = s.startsWith("+") ? 1 : 0;
    if (pos === s.length) return NaN;
    while (pos < s.length) {
      part.lastIndex = pos;
      const m = part.exec(s);
      if (!m) return NaN;
      total += Number(m[1]) * seconds[m[2]];
      pos = part.lastIndex;
    }
    return total;
  };

  const phrase = (raw, value) => {
    if (!value) return t("off: no scheduled polls");
    const m = /^(\d+)([mhd])$/i.exec(raw);
    if (!m) return t("every %s", raw);
    const unit = units[m[2].toLowerCase()];
    const n = Number(m[1]);
    return t("every %s %s", n, t(n === 1 ? unit : unit + "s"));
  };

  const problem = (kind, value, full) => {
    if (Number.isNaN(value)) return t("Use 30m, 6h, 1d or off.");
    if (!value) return "";
    if (value > 7 * 86400) return t("Use an interval of 7 days or less.");
    if (kind === "quick" && value < 300) return t("Allow at least 5 minutes between quick syncs.");
    if (kind === "full" && value < 3600) return t("Allow at least 1 hour between full syncs.");
    if (kind === "web" && value < 21600) return t("Allow at least 6 hours between browser syncs.");
    if (kind === "quick" && full >= 3600 && value >= full) return t("Choose a shorter interval than the full sync.");
    return "";
  };

  const init = (root, signal) => {
    for (const row of root.querySelectorAll(".sched-row")) {
      const fields = [...row.querySelectorAll(".ival-box input.interval")];
      const fullInput = fields.find(input => input.dataset.kind === "full");
      if (!fullInput) continue;
      const describe = () => {
        const full = duration(fullInput.value);
        for (const input of fields) {
          const hint = input.parentElement.querySelector(".ival-hint");
          const raw = input.value.trim();
          const value = duration(raw);
          const error = problem(input.dataset.kind, value, full);
          input.setCustomValidity(error);
          if (error) input.setAttribute("aria-invalid", "true");
          else input.removeAttribute("aria-invalid");
          hint.classList.toggle("bad", !!error);
          const message = error || phrase(raw, value) + (hint.dataset.defaultNote || "");
          if (hint.textContent !== message) hint.textContent = message;
          const label = row.querySelector(`[data-cadence="${input.dataset.kind}"]`);
          if (label) {
            label.classList.toggle("bad", !!error);
            label.textContent = error ? t("Check interval") : value ? phrase(raw, value) : t("Off");
          }
        }
      };
      describe();
      for (const input of fields) input.addEventListener("input", describe, { signal });
    }
  };

  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
