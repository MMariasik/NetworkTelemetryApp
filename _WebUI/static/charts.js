/* Minimal dependency-free SVG charts for the NTA panel (the lab has no internet, so no CDN).
   Thin marks, recessive grid, one axis, hover tooltips; DOM text set via textContent only. */
const NtaCharts = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const el = (tag, attrs, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  };
  const num = v => Math.abs(v) >= 1000 ? v.toLocaleString("pl-PL", {maximumFractionDigits: 0})
                                       : v.toLocaleString("pl-PL", {maximumFractionDigits: 2});
  const bytes = v => { const u = ["B", "kB", "MB", "GB"]; let i = 0;
    while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; } return v.toFixed(i || (v > 0 && v < 10 && v % 1) ? 1 : 0) + " " + u[i] + "/s"; };
  const fmtTime = (d, span) => span > 2 * 86400e3
    ? d.toLocaleDateString("pl-PL", {day: "2-digit", month: "2-digit"}) + " " + d.toLocaleTimeString("pl-PL", {hour: "2-digit", minute: "2-digit"})
    : d.toLocaleTimeString("pl-PL", {hour: "2-digit", minute: "2-digit"});
  function niceMax(v) { if (v <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))); const n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; }
  function tooltip(box) { let t = box.querySelector(".tip"); if (!t) { t = document.createElement("div"); t.className = "tip"; box.appendChild(t); } return t; }
  function setTip(t, rows, x, y, box) {
    t.replaceChildren();
    rows.forEach((r, i) => {
      const line = document.createElement("div");
      if (r.color) { const k = document.createElement("span"); k.className = "k"; k.style.background = r.color; line.appendChild(k); }
      const b = document.createElement("b"); b.textContent = r.value; line.appendChild(b);
      if (r.label) line.appendChild(document.createTextNode(" " + r.label));
      t.appendChild(line);
    });
    t.style.display = "block";
    const w = t.offsetWidth, bw = box.clientWidth;
    t.style.left = Math.min(Math.max(0, x + 12), bw - w) + "px"; t.style.top = Math.max(0, y - 10) + "px";
  }
  function empty(box, text) { box.replaceChildren(); const p = document.createElement("p"); p.className = "muted"; p.textContent = text || "Brak danych w tym okresie."; box.appendChild(p); }

  /* Line chart over time. series: [{name, points:[{x:Date, y}]}] (1-2 series, one axis) */
  function lines(box, series, opt = {}) {
    series = series.filter(s => s.points.length);
    if (!series.length) return empty(box);
    const fmt = opt.format || num;
    const W = 640, H = 220, L = 56, R = 12, T = 10, B = 26;
    const all = series.flatMap(s => s.points);
    const x0 = Math.min(...all.map(p => +p.x)), x1 = Math.max(...all.map(p => +p.x)) || x0 + 1;
    const ymax = niceMax(Math.max(...all.map(p => p.y)));
    const sx = v => L + (W - L - R) * ((+v - x0) / Math.max(1, x1 - x0)), sy = v => T + (H - T - B) * (1 - v / ymax);
    box.replaceChildren();
    const svg = el("svg", {viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": series.map(s => s.name).join(", ")}, box);
    const g = el("g", {class: "grid"}, svg);
    for (let i = 0; i <= 4; i++) { const v = ymax * i / 4, y = sy(v);
      el("line", {x1: L, x2: W - R, y1: y, y2: y}, g);
      el("text", {x: L - 6, y: y + 4, "text-anchor": "end"}, svg).textContent = fmt(v); }
    for (let i = 0; i <= 4; i++) { const v = x0 + (x1 - x0) * i / 4;
      el("text", {x: sx(v), y: H - 6, "text-anchor": i === 0 ? "start" : i === 4 ? "end" : "middle"}, svg).textContent = fmtTime(new Date(v), x1 - x0); }
    const colors = [css("--series-1"), css("--series-2")];
    series.forEach((s, i) => el("path", {d: s.points.map((p, j) => (j ? "L" : "M") + sx(p.x).toFixed(1) + " " + sy(p.y).toFixed(1)).join(""),
      fill: "none", stroke: colors[i], "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round"}, svg));
    if (series.length > 1) { const lg = document.createElement("div"); lg.className = "legend";
      series.forEach((s, i) => { const sp = document.createElement("span"); sp.style.setProperty("--c", colors[i]); sp.textContent = s.name; lg.appendChild(sp); }); box.appendChild(lg); }
    const hair = el("line", {y1: T, y2: H - B, stroke: css("--text-secondary"), "stroke-width": 1, visibility: "hidden"}, svg);
    const dots = series.map((s, i) => el("circle", {r: 4, fill: colors[i], stroke: css("--surface-1"), "stroke-width": 2, visibility: "hidden"}, svg));
    const tip = tooltip(box);
    const hit = el("rect", {x: L, y: T, width: W - L - R, height: H - T - B, fill: "transparent"}, svg);
    hit.addEventListener("pointermove", ev => {
      const r = svg.getBoundingClientRect(), vx = (ev.clientX - r.left) * W / r.width;
      const t = x0 + (vx - L) / (W - L - R) * (x1 - x0);
      const rows = [];
      let hx = null;
      series.forEach((s, i) => { let best = s.points[0];
        for (const p of s.points) if (Math.abs(+p.x - t) < Math.abs(+best.x - t)) best = p;
        hx = sx(best.x); dots[i].setAttribute("cx", hx); dots[i].setAttribute("cy", sy(best.y)); dots[i].setAttribute("visibility", "visible");
        rows.push({value: fmt(best.y), label: series.length > 1 ? s.name : "", color: series.length > 1 ? colors[i] : null});
        if (i === 0) rows.unshift({value: best.x.toLocaleString("pl-PL"), label: ""}); });
      hair.setAttribute("x1", hx); hair.setAttribute("x2", hx); hair.setAttribute("visibility", "visible");
      setTip(tip, rows, ev.clientX - box.getBoundingClientRect().left, ev.clientY - box.getBoundingClientRect().top, box);
    });
    hit.addEventListener("pointerleave", () => { tip.style.display = "none"; hair.setAttribute("visibility", "hidden"); dots.forEach(d => d.setAttribute("visibility", "hidden")); });
  }

  /* Count per time bucket (vertical bars). data: [{x:Date, y}] */
  function timeBars(box, data, opt = {}) {
    if (!data.length) return empty(box, "Brak alertów w tym okresie.");
    const W = 640, H = 200, L = 40, R = 8, T = 10, B = 26, step = opt.stepMs || 3600e3;
    // the x axis spans the whole selected range (opt.from .. now), not only the buckets with data
    const x0 = Math.floor(Math.min(opt.from ? +opt.from : Infinity, ...data.map(d => +d.x)) / step) * step;
    const x1 = Math.max(Date.now(), ...data.map(d => +d.x)) + step;
    const n = Math.max(1, Math.round((x1 - x0) / step)), bw = (W - L - R) / n;
    const ymax = niceMax(Math.max(...data.map(d => d.y)));
    const sy = v => T + (H - T - B) * (1 - v / ymax);
    box.replaceChildren();
    const svg = el("svg", {viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "alerty w czasie"}, box);
    const g = el("g", {class: "grid"}, svg);
    for (let i = 0; i <= 4; i++) { const v = ymax * i / 4; el("line", {x1: L, x2: W - R, y1: sy(v), y2: sy(v)}, g);
      el("text", {x: L - 6, y: sy(v) + 4, "text-anchor": "end"}, svg).textContent = num(v); }
    [0, Math.floor(n / 2), n - 1].forEach(i => el("text", {x: L + bw * (i + .5), y: H - 6, "text-anchor": "middle"}, svg)
      .textContent = fmtTime(new Date(x0 + i * step), x1 - x0));
    const tip = tooltip(box);
    data.forEach(d => {
      const i = Math.round((+d.x - x0) / step), w = Math.max(1, Math.min(bw - 2, 24)), x = L + i * bw + (bw - w) / 2, y = sy(d.y);
      const bar = el("path", {d: roundedTop(x, y, w, H - B - y, Math.min(4, w / 2)), fill: css("--series-1")}, svg);
      const hit = el("rect", {x: L + i * bw, y: T, width: bw, height: H - T - B, fill: "transparent", tabindex: 0}, svg);
      const show = ev => { bar.setAttribute("opacity", .8);
        const rb = box.getBoundingClientRect(), rr = hit.getBoundingClientRect();
        setTip(tip, [{value: num(d.y), label: opt.unit || ""}, {value: d.x.toLocaleString("pl-PL"), label: ""}], rr.left - rb.left + rr.width / 2, rr.top - rb.top + 20, box); };
      hit.addEventListener("pointermove", show); hit.addEventListener("focus", show);
      const hide = () => { bar.removeAttribute("opacity"); tip.style.display = "none"; };
      hit.addEventListener("pointerleave", hide); hit.addEventListener("blur", hide);
    });
  }
  function roundedTop(x, y, w, h, r) {
    if (h <= 0) return ""; r = Math.min(r, h);
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  /* Horizontal bars with direct value labels. items: [{label, value}] */
  function hBars(box, items) {
    if (!items.length) return empty(box, "Brak alertów w tym okresie.");
    const W = 640, rowH = 22, L = 230, R = 50, H = items.length * rowH + 4;
    const max = Math.max(...items.map(i => i.value));
    box.replaceChildren();
    const svg = el("svg", {viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "typy alertów"}, box);
    items.forEach((it, i) => {
      const y = i * rowH + 3, w = Math.max(2, (W - L - R) * it.value / max);
      el("text", {x: L - 8, y: y + 13, "text-anchor": "end"}, svg).textContent = it.label;
      el("path", {d: `M${L},${y + 2}H${L + w - 4}Q${L + w},${y + 2} ${L + w},${y + 6}V${y + 14}Q${L + w},${y + 18} ${L + w - 4},${y + 18}H${L}Z`, fill: css("--series-1")}, svg);
      el("text", {x: L + w + 6, y: y + 14}, svg).textContent = num(it.value);
    });
  }
  return {lines, timeBars, hBars, bytes, num};
})();
