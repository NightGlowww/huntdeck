// The password field shows when Caps Lock is on: a refused password is
// usually a capitalised one.
(() => {
  const field = document.getElementById("password");
  const hint = document.getElementById("pw-caps");
  if (!field) return;
  const reveal = document.querySelector("[data-auth-reveal]");
  if (reveal) {
    const setVisible = (visible) => {
      field.type = visible ? "text" : "password";
      reveal.title = visible ? reveal.dataset.hide : reveal.dataset.show;
      reveal.setAttribute("aria-label", reveal.title);
      reveal.querySelector("[data-eye]").toggleAttribute("hidden", visible);
      reveal.querySelector("[data-eye-off]").toggleAttribute("hidden", !visible);
    };
    setVisible(false);
    reveal.hidden = false;
    reveal.addEventListener("click", () => setVisible(field.type === "password"));
    window.addEventListener("pagehide", () => setVisible(false));
  }
  if (!hint) return;
  const show = (on) => { hint.hidden = !on; };
  const check = (e) => {
    if (typeof e.getModifierState !== "function") return;
    show(e.getModifierState("CapsLock"));
  };
  field.addEventListener("keydown", check);
  field.addEventListener("keyup", check);
  field.addEventListener("blur", () => show(false));
})();
