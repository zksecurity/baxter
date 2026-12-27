// A swipe goes to the view on that side.
(() => {
  const page = document.querySelector(".policy");
  const views = [...page.querySelectorAll(".views input")];
  let start = null;
  page.addEventListener("touchstart", (e) => {
    const t = e.touches[0];
    // The edges of the screen belong to the browser, for going back.
    const edge = t.clientX < 24 || t.clientX > innerWidth - 24;
    start = e.touches.length === 1 && !edge ? { x: t.clientX, y: t.clientY, at: e.timeStamp } : null;
  }, { passive: true });
  page.addEventListener("touchcancel", () => { start = null; }, { passive: true });
  page.addEventListener("touchend", (e) => {
    if (!start || !getSelection().isCollapsed) return;
    const t = e.changedTouches[0], x = t.clientX - start.x, y = t.clientY - start.y;
    const swipe = Math.abs(x) > 50 && Math.abs(x) > 2 * Math.abs(y) && e.timeStamp - start.at < 600;
    start = null;
    if (!swipe) return;
    const step = x < 0 ? 1 : -1;
    let i = views.findIndex((v) => v.checked) + step;
    while (views[i]?.disabled) i += step;
    if (!views[i]) return;
    views[i].checked = true;
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    for (const v of page.querySelectorAll(".view")) {
      v.animate([{ transform: `translateX(${step * 24}px)`, opacity: 0 }, { transform: "none", opacity: 1 }], { duration: 140, easing: "ease-out" });
    }
  }, { passive: true });
})();
