document.addEventListener("DOMContentLoaded", () => {
  // Mobile menu toggle
  const toggleBtn = document.querySelector(".toggle");
  const menu = document.querySelector(".menu");
  if (toggleBtn && menu) {
    toggleBtn.addEventListener("click", () => {
      const open = menu.classList.toggle("open");
      toggleBtn.setAttribute("aria-expanded", String(open));
    });
    menu.querySelectorAll("li > a").forEach((link) => {
      const sub = link.nextElementSibling;
      if (sub && sub.tagName === "UL") {
        link.addEventListener("click", (e) => {
          if (window.innerWidth <= 820) {
            e.preventDefault();
            link.parentElement.classList.toggle("sub-open");
          }
        });
      }
    });
  }

  // Hero slider
  const slides = Array.from(document.querySelectorAll(".slide"));
  const dots = Array.from(document.querySelectorAll(".slider-dot"));
  let current = 0;

  function goToSlide(index) {
    if (!slides.length) return;
    slides[current].classList.remove("active");
    if (dots[current]) dots[current].classList.remove("active");
    current = (index + slides.length) % slides.length;
    slides[current].classList.add("active");
    if (dots[current]) dots[current].classList.add("active");
  }

  document.querySelectorAll("[data-s]").forEach((btn) => {
    btn.addEventListener("click", () => goToSlide(current + Number(btn.dataset.s)));
  });
  dots.forEach((dot, idx) => {
    dot.addEventListener("click", () => goToSlide(idx));
  });
  if (slides.length > 1 && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    setInterval(() => goToSlide(current + 1), 5000);
  }

  // Featured colleges horizontal carousel
  const track = document.querySelector(".track");
  if (track) {
    document.querySelectorAll("[data-c]").forEach((btn) => {
      btn.addEventListener("click", () => {
        track.scrollBy({ left: 340 * Number(btn.dataset.c), behavior: "smooth" });
      });
    });
  }

  // District tabs + live college search
  const tabs = Array.from(document.querySelectorAll(".dist-tab"));
  const searchInput = document.getElementById("college-search");
  const groups = Array.from(document.querySelectorAll(".district-group"));
  const emptyMsg = document.getElementById("dir-empty");
  let activeDistrict = "all";

  function applyFilter() {
    if (!groups.length) return;
    const term = searchInput ? searchInput.value.trim().toLowerCase() : "";
    let visibleTotal = 0;

    groups.forEach((group) => {
      const groupDist = group.dataset.district;
      const distMatch = activeDistrict === "all" || groupDist === activeDistrict;
      let groupCount = 0;

      group.querySelectorAll(".dir-card").forEach((card) => {
        const text = (card.dataset.search || "").toLowerCase();
        const show = distMatch && (!term || text.includes(term));
        card.style.display = show ? "" : "none";
        if (show) {
          groupCount += 1;
          visibleTotal += 1;
        }
      });
      group.style.display = groupCount > 0 ? "" : "none";
    });

    if (emptyMsg) emptyMsg.style.display = visibleTotal === 0 ? "block" : "none";
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      activeDistrict = tab.dataset.district || "all";
      applyFilter();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", applyFilter);
  }

  // Clicking a district diamond filters the directory and scrolls smoothly
  document.querySelectorAll("[data-jump-district]").forEach((link) => {
    link.addEventListener("click", () => {
      const targetDist = link.dataset.jumpDistrict;
      const matchingTab = tabs.find((t) => t.dataset.district === targetDist);
      if (matchingTab) {
        tabs.forEach((t) => t.classList.remove("active"));
        matchingTab.classList.add("active");
        activeDistrict = targetDist;
        applyFilter();
      }
    });
  });
});
