(function () {
  try {
    const savedTheme = localStorage.getItem("sm-theme");
    if (savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  } catch {
    // Ignore storage errors (e.g. private browsing restrictions).
  }
})();

function updateThemeButtons(isDark) {
  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.setAttribute("aria-pressed", String(isDark));
    button.setAttribute("title", isDark ? "Switch to light mode" : "Switch to dark mode");
    button.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    button.textContent = isDark ? "☀ Light" : "☾ Dark";
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const initialDark = document.documentElement.getAttribute("data-theme") === "dark";
  updateThemeButtons(initialDark);

  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const nextDark = document.documentElement.getAttribute("data-theme") !== "dark";
      if (nextDark) {
        document.documentElement.setAttribute("data-theme", "dark");
      } else {
        document.documentElement.removeAttribute("data-theme");
      }
      try {
        localStorage.setItem("sm-theme", nextDark ? "dark" : "light");
      } catch {
        // Ignore storage errors.
      }
      updateThemeButtons(nextDark);
    });
  });

  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.togglePassword);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
    });
  });

  document.querySelectorAll("[data-toggle-secret]").forEach((button) => {
    button.addEventListener("click", () => {
      const target = button.parentElement && button.parentElement.querySelector("[data-secret-value]");
      if (!target) return;
      const hidden = target.dataset.secretHidden !== "false";
      if (hidden) {
        target.textContent = target.dataset.secretValue;
        target.dataset.secretHidden = "false";
        button.textContent = "Hide";
      } else {
        target.textContent = "••••••••";
        target.dataset.secretHidden = "true";
        button.textContent = "Show";
      }
    });
  });

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      const value = button.dataset.copy;
      try {
        await navigator.clipboard.writeText(value);
        button.textContent = "Copied";
        setTimeout(() => button.textContent = "Copy", 1400);
      } catch {
        window.prompt("Copy this ID:", value);
      }
    });
  });

  document.querySelectorAll(".flash").forEach((flash) => {
    const close = flash.querySelector("button");
    if (close) close.addEventListener("click", () => flash.remove());
  });

  document.querySelectorAll("input[type='file'][data-max-mb]").forEach((input) => {
    input.addEventListener("change", () => {
      const maxBytes = Number(input.dataset.maxMb) * 1024 * 1024;
      const file = input.files && input.files[0];
      if (file && file.size > maxBytes) {
        window.alert(`Please select an image smaller than ${input.dataset.maxMb} MB.`);
        input.value = "";
      }
    });
  });
});