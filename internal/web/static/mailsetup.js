// Project inbox › Setup, while a setup runs: asks every second or so how far
// it's got, and reloads the page when a step finishes or the run ends
// (requests fail for a moment while HuntDeck restarts to use the new key).
(() => {
  const init = (_root, signal) => {
    // Both forms remain mounted, including a draft when switching paths.
    // Without scripts each link still lands at its corresponding form.
    const picker = _root.querySelector("[data-mail-method]");
    if (picker) {
      const connection = _root.querySelector(".msetup-conn");
      const deploy = _root.querySelector("#msetup-form");
      const permissions = _root.querySelector(".msetup-about");
      const methods = [...picker.querySelectorAll("a")];
      const show = (install) => {
        connection.hidden = install;
        deploy.hidden = permissions.hidden = !install;
        for (const link of methods) {
          if ((link.hash === "#msetup-form") === install) link.setAttribute("aria-current", "true");
          else link.removeAttribute("aria-current");
        }
      };
      const fromHash = () => show(location.hash === "#msetup-form");
      show(location.hash === "#msetup-form" ||
        (!location.hash && picker.querySelector('[href="#msetup-form"][aria-current]') !== null));
      picker.hidden = false;
      picker.addEventListener("click", event => {
        const link = event.target.closest("a");
        if (!link || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
        event.preventDefault();
        history.replaceState(history.state, "", link.hash);
        fromHash();
      }, { signal });
      window.addEventListener("hashchange", fromHash, { signal });
    }
    const run = document.querySelector("[data-setup-running]");
    if (!run) return;
    const seen = run.querySelectorAll(".msetup-steps li").length;
    let timer = 0;

    async function check() {
      if (signal.aborted) return;
      try {
        const res = await fetch("/email/setup/status", { cache: "no-store", headers: { Accept: "application/json" }, signal });
        if (res.ok) {
          const st = await res.json();
          if (st.saved) {
            location.replace("/email/setup?msg=huntmail-set-up#acct-huntmail");
            return;
          }
          if (!st.running || st.steps !== seen) {
            location.replace("/email/setup");
            return;
          }
        }
      } catch {
        // restarting: try again
      }
      if (!signal.aborted) timer = setTimeout(check, 1200);
    }

    timer = setTimeout(check, 800);
    signal.addEventListener("abort", () => clearTimeout(timer), { once: true });
  };
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
