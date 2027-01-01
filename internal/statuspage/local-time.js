// Keep the server's UTC value available without scripts and on hover.
const hours = {hour: "2-digit", minute: "2-digit", hourCycle: "h23"};
const clock = new Intl.DateTimeFormat("en-GB", hours);
const calendar = new Intl.DateTimeFormat("sv-SE", {year: "numeric", month: "2-digit", day: "2-digit"});
const zonedClock = new Intl.DateTimeFormat("en-GB", {...hours, timeZoneName: "short"});
function localTime(date, showZone = false) {
  const today = date.toDateString() === new Date().toDateString();
  if (today && !showZone) return clock.format(date);
  const time = zonedClock.format(date).replace(/GMT\+0$/, "GMT");
  return today ? time : calendar.format(date) + " " + time;
}
// A browser can report UTC even on a computer set to another time zone.
// Make the zone explicit for credential usage, including today's events.
for (const field of document.querySelectorAll("time[datetime]:not(.countdown-clock)")) {
  const date = new Date(field.dateTime);
  if (!Number.isFinite(date.getTime())) continue;
  field.title = field.textContent;
  field.textContent = localTime(date, field.classList.contains("usage-time"));
}
for (const field of document.querySelectorAll([
  ".identity-details dd", ".term", ".row-meta",
  ".log-attributes dd > bdi:not([title])"
].join(","))) {
  const utc = field.textContent;
  for (const text of field.childNodes) {
    if (text.nodeType !== Node.TEXT_NODE) continue;
    text.data = text.data.replace(/(\d{4}-\d\d-\d\d) (\d\d:\d\d) UTC/g, (value, date, time) => {
      const ms = Date.parse(date + "T" + time + "Z");
      if (!Number.isFinite(ms)) return value;
      field.title = utc;
      return localTime(new Date(ms));
    });
  }
}
