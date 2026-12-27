// Keep the history fresh without replacing the navigation or moving focus
// out of an expanded change. A hidden tab does not need live updates.
(() => {
  let main = document.querySelector("[data-history]");
  async function refresh() {
    if (!document.hidden) {
      try {
        const response = await fetch(location.pathname, {
          headers: {"X-Baxter-History": main.dataset.history},
          redirect: "error", cache: "no-store",
        });
        if (!response.ok) return;
        if (response.status === 200) {
          const doc = new DOMParser().parseFromString(await response.text(), "text/html");
          const next = doc.querySelector("[data-history]");
          if (!next) return;
          const focused = document.activeElement?.closest("details")?.dataset.event;
          for (const change of next.querySelectorAll("details")) {
            change.open = !!main.querySelector('details[open][data-event="' + change.dataset.event + '"]');
          }
          for (const field of next.querySelectorAll("time")) {
            field.title = field.textContent;
            field.textContent = localTime(new Date(field.dateTime));
          }
          main.replaceWith(next);
          main = next;
          if (focused) main.querySelector('details[data-event="' + focused + '"] summary')?.focus({preventScroll: true});
        }
      } catch {
        // Keep the last snapshot on a transient connection failure.
      }
    }
    setTimeout(refresh, main.querySelector(".timeline-writing") ? 1000 : 3000);
  }
  setTimeout(refresh, 1000);
})();
