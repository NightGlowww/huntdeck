// Review one previously recorded browser request. Nothing in the archive
// becomes a link, an outgoing request, a score input or a server setting.
const queueAccessRecord = (() => {
  function webURL(value) {
    if (typeof value !== "string" || !/^https?:\/\//i.test(value) || /[\s\\]/.test(value)) return null;
    try {
      const url = new URL(value);
      if (url.username || url.password || !url.hostname || url.hostname.includes("*")) return null;
      url.hash = "";
      return url;
    } catch {
      return null;
    }
  }

  function target(kind, value) {
    if (kind === "url") return webURL(value);
    if (kind !== "domain" || !value || /[\s*:/?#@%\\]/.test(value)) return null;
    return webURL("https://" + value);
  }

  function valid(record) {
    return record && Number.isSafeInteger(record.at) && record.at > 0 && record.at <= Date.now() &&
      Number.isInteger(record.status) && (record.status === 0 || (record.status >= 200 && record.status < 600)) &&
      ["HTTP", "HTTPS"].includes(record.protocol) && ["unknown", "local", "other"].includes(record.network);
  }

  function review(data, kind, value) {
    const expected = target(kind, value);
    if (!expected) return { error: "unsupported" };
    const entries = data?.log?.entries;
    if (!Array.isArray(entries)) return { error: "invalid" };
    let latest, conflict = false;
    for (const entry of entries) {
      const url = webURL(entry?.request?.url);
      if (!url) continue;
      if (kind === "url" ? url.href !== expected.href : url.host !== expected.host) continue;
      const date = entry.startedDateTime;
      if (typeof date !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/.test(date)) {
        return { error: "unknown" };
      }
      const at = Date.parse(date);
      // Date.parse normalizes dates such as February 30 into the next month.
      const day = date.slice(0, 10);
      if (!Number.isFinite(at) || at > Date.now() || Number(date.slice(11, 13)) > 23 ||
          new Date(day).toISOString().slice(0, 10) !== day) return { error: "unknown" };
      if (latest && at < latest.at) continue;
      const cached = [entry, entry.response].some(source => source && (source._fromCache ||
        source._fromDiskCache || source._fromMemoryCache || source._fetchedViaServiceWorker ||
        source._fromServiceWorker || source._serviceWorkerResponseSource || source._cacheStorageCacheName));
      const result = { at, status: entry.response?.status, protocol: url.protocol === "https:" ? "HTTPS" : "HTTP", network: "unknown" };
      const error = cached ? "cached" : !valid(result) ? "unknown" : null;
      if (latest && latest.at === at) {
        conflict ||= latest.error !== error || latest.result.status !== result.status || latest.result.protocol !== result.protocol;
      } else {
        conflict = false;
        latest = { at, error, result };
      }
    }
    if (!latest) return { error: "missing" };
    if (conflict) return { error: "conflict" };
    return latest.error ? { error: latest.error } : { result: latest.result };
  }

  return { target, review, valid };
})();

(() => {
  const describe = status => {
    if (!status) return t("No HTTP response recorded");
    if (status === 304) return t("Not modified");
    if (status === 401) return t("Authentication required");
    if (status === 403) return t("Access denied");
    if (status === 404) return t("Resource not found");
    if (status >= 500) return t("Server error");
    if (status >= 400) return t("Client error");
    if (status >= 300) return t("Redirect");
    return t("Response received");
  };

  function init(root, signal) {
    const dialog = root.querySelector("#access-record");
    const trigger = root.querySelector("[data-access-open]");
    if (!trigger || !dialog?.showModal) return;
    const select = dialog.querySelector("#qa-target");
    const scope = dialog.querySelector("#qa-scope");
    const address = dialog.querySelector("#qa-address");
    const file = dialog.querySelector("#qa-file");
    const pick = dialog.querySelector("[data-qa-pick]");
    const saved = dialog.querySelector("[data-qa-saved]");
    const preview = dialog.querySelector(".qa-preview");
    const network = dialog.querySelector("#qa-environment");
    const message = dialog.querySelector(".qa-message");
    const save = dialog.querySelector("[data-qa-save]");
    const remove = dialog.querySelector("[data-qa-remove]");
    const storageError = dialog.querySelector("[data-qa-storage-error]");
    const choices = new Map();
    const timeFormat = new Intl.DateTimeFormat(document.documentElement.lang, {
      year: "numeric", month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short",
    });
    const shortDate = new Intl.DateTimeFormat(document.documentElement.lang, { month: "short", day: "numeric" });
    let candidate, source, generation = 0;

    function notice(text = "", error = false) {
      storageError.hidden = true;
      message.hidden = !text;
      message.classList.toggle("qa-error", error);
      message.textContent = text;
    }

    function details(el, item) {
      const heading = document.createElement("strong");
      heading.textContent = (item.status ? "HTTP " + item.status + " · " : "") + describe(item.status);
      const time = document.createElement("time");
      time.dateTime = new Date(item.at).toISOString();
      time.textContent = timeFormat.format(item.at);
      const meta = document.createElement("span");
      const origin = [...network.options].find(o => o.value === item.network);
      meta.append("HAR · " + item.protocol + " · ", time);
      if (origin && item.network !== "unknown") meta.append(" · " + origin.textContent);
      el.replaceChildren(heading, meta);
    }

    function render() {
      let count = 0;
      for (const row of choices.values()) {
        if (!row.record) {
          row.badge.remove();
          continue;
        }
        count++;
        const rec = row.record;
        const result = rec.status ? "HTTP " + rec.status : t("No response");
        row.badge.textContent = "HAR · " + result + " · " + shortDate.format(rec.at);
        row.badge.setAttribute("aria-label", ["HAR", result, timeFormat.format(rec.at), row.label].join(" · "));
        if (!row.badge.isConnected) row.tags.append(row.badge);
      }
      const total = trigger.querySelector(".count");
      total.textContent = String(count);
      total.hidden = !count;
      trigger.setAttribute("aria-label", count ? t("Check access record") + " · " + t("Saved records on this page: %d", count) : t("Check access record"));
    }

    function change() {
      ++generation;
      candidate = null;
      save.disabled = true;
      preview.hidden = true;
      file.value = "";
      notice();
      const row = choices.get(select.value);
      pick.disabled = !row || !queueAccessRecord.target(row.kind, row.value);
      scope.textContent = !row ? t("Exact web addresses and domain names only.") :
        pick.disabled ? t("This item has no single web address to check.") :
        row.kind === "domain" ? t("The host must match exactly.") : t("The full URL must match, except for the fragment.");
      address.hidden = !row || pick.disabled || (row.kind !== "url" && row.value.length < 26 && dialog.clientWidth > 400);
      address.textContent = address.hidden ? "" : row.value;
      saved.hidden = !row?.record;
      network.value = row?.record?.network || "unknown";
      if (row?.record) details(saved.querySelector("[data-qa-summary]"), row.record);
    }

    function open(key, button) {
      source = button;
      select.value = key;
      dialog.showModal();
      change();
      select.focus();
    }

    for (const tr of root.querySelectorAll(".qlist tr[data-access-record-id]")) {
      const key = tr.dataset.accessRecordId;
      const kind = tr.dataset.accessKind;
      const value = tr.querySelector(".qtarget code").textContent;
      const name = tr.querySelector(".c-prog a").textContent;
      const platform = tr.querySelector(".prog-platform").textContent;
      const label = name + " · " + value + " (" + platform + ")";
      const badge = document.createElement("button");
      badge.type = "button";
      badge.className = "qa-record";
      badge.setAttribute("aria-haspopup", "dialog");
      badge.setAttribute("aria-controls", dialog.id);
      badge.addEventListener("click", () => open(key, badge), { signal });
      const row = { kind, value, label, badge, tags: tr.querySelector(".qtags") };
      try {
        const record = JSON.parse(sessionStorage.getItem(queueAccessPrefix + key));
        if (queueAccessRecord.valid(record)) row.record = record;
      } catch { /* the file can still be reviewed if storage is disabled */ }
      choices.set(key, row);
      select.add(new Option(label, key));
    }
    if (!choices.size) return;
    trigger.addEventListener("click", () => open("", trigger), { signal });
    select.addEventListener("change", change, { signal });
    for (const b of dialog.querySelectorAll("[data-access-close]")) b.addEventListener("click", () => dialog.close(), { signal });
    dialog.addEventListener("close", () => {
      change();
      (source?.isConnected ? source : trigger).focus({ preventScroll: true });
    }, { signal });
    pick.addEventListener("click", () => file.click(), { signal });
    file.addEventListener("change", async () => {
      const archive = file.files?.[0];
      file.value = "";
      const row = choices.get(select.value);
      if (!archive || !row || pick.disabled || !dialog.open) return;
      const version = ++generation;
      save.disabled = true;
      preview.hidden = true;
      candidate = null;
      const errors = {
        invalid: t("Choose a valid HAR file up to 16 MB."),
        unknown: t("No usable time or HTTP status for this request."),
        missing: t("No matching request in this file."),
        cached: t("This response came from a cache or service worker."),
        conflict: t("Multiple records at the same time disagree."),
      };
      if (archive.size > 16 * 1024 * 1024) return notice(errors.invalid, true);
      notice(t("Reading the file locally…"));
      let review;
      try {
        const text = await archive.text();
        if (!dialog.open || signal.aborted || generation !== version) return;
        review = queueAccessRecord.review(JSON.parse(text), row.kind, row.value);
      } catch {
        if (generation === version && !signal.aborted) notice(errors.invalid, true);
        return;
      }
      if (!review.result) return notice(errors[review.error] || errors.invalid, true);
      if (row.record && row.record.at > review.result.at) return notice(t("This record predates the saved observation."), true);
      if (row.record?.at === review.result.at &&
          (row.record.status !== review.result.status || row.record.protocol !== review.result.protocol)) {
        return notice(errors.conflict, true);
      }
      if (row.record?.at === review.result.at) {
        notice(t("This record has already been saved."));
        return;
      }
      candidate = review.result;
      network.value = "unknown";
      details(message, candidate);
      preview.hidden = false;
      save.disabled = false;
      message.scrollIntoView({ block: "nearest" });
    }, { signal });
    save.addEventListener("click", () => {
      const row = choices.get(select.value);
      if (!candidate || !row || !dialog.open) return;
      const record = { ...candidate, network: network.value };
      if (!queueAccessRecord.valid(record)) return;
      try { sessionStorage.setItem(queueAccessPrefix + select.value, JSON.stringify(record)); }
      catch {
        storageError.hidden = false;
        storageError.scrollIntoView({ block: "nearest" });
        return;
      }
      row.record = record;
      render();
      dialog.close();
      window.hdToast?.(t("Summary saved in this tab"));
    }, { signal });
    remove.addEventListener("click", async () => {
      const key = select.value, row = choices.get(key);
      if (!row?.record) return;
      const question = t("This only removes the summary in this tab. The original file is unchanged.");
      if (!await askInPage(question, remove.textContent, true)) return;
      if (signal.aborted || !dialog.open || key !== select.value) return;
      try { sessionStorage.removeItem(queueAccessPrefix + key); }
      catch {
        storageError.hidden = false;
        storageError.scrollIntoView({ block: "nearest" });
        return;
      }
      delete row.record;
      render();
      change();
      notice(t("Record removed"));
      select.focus();
    }, { signal });
    render();
    trigger.hidden = false;
    root.querySelector("[data-access-fallback]").hidden = true;
  }

  window.HuntDeck.onMount(init);
})();
