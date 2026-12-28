// Ordinary form submission works without JS. Avoid submitting stale values
// from a branch of the form that is no longer relevant.
(() => {
  const init = (root, signal) => {
    for (const form of (root || document).querySelectorAll('[data-review-form]')) {
      const status = form.elements.namedItem('status');
      const update = () => {
        for (const group of form.querySelectorAll('[data-for-status]')) {
          const show = group.dataset.forStatus === status.value;
          group.hidden = !show;
          for (const field of group.querySelectorAll('input,select')) {
            field.disabled = !show;
            field.required = show && field.name !== 'retested_at';
          }
        }
      };
      status.addEventListener('change', update, { signal });
      window.addEventListener('pageshow', update, { signal });
      update();
    }
  };
  if (window.HuntDeck) window.HuntDeck.onMount(init);
  else init(document, new AbortController().signal);
})();
