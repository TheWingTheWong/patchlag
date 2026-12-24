"use strict";
// patchlag site: everything is drawn from data.json, produced by `python -m patchlag build`.

// Colour follows the release, never its rank (validated categorical slots).
const COLOR = {
  "debian:12": "#2a78d6", "ubuntu:22.04": "#eb6834", "rhel:9": "#1baf7a", "ubuntu:24.04": "#eda100",
  "ubuntu:26.04": "#e87ba4", "rhel:8": "#008300", "debian:13": "#6250d6", "rhel:10": "#e34948",
  "fedora:44": "#0f8ea3", "fedora:45": "#7d6149",
};
const ORDER = ["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04", "rhel:8", "rhel:9", "rhel:10",
  "fedora:44", "fedora:45"];
const DEFAULT_ON = new Set(["debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04", "rhel:9", "fedora:44"]);
const XMAX = { matched: 180, fedora: 60, kernel: 180, kev: 180 };
// Tabs that compare a fixed set of releases on the same CVEs: every one of them is always drawn.
const FIXED = { matched: ["debian:13", "ubuntu:24.04"], fedora: ["fedora:44", "debian:13", "ubuntu:26.04"] };

let S = null;
let cohort = "matched";
const on = new Set(DEFAULT_ON);
const $ = (id) => document.getElementById(id);
const pct = (x) => (x === null || x === undefined ? "n/a" : `${Math.round(x * 100)}%`);
const days = (x) => (x === null || x === undefined ? "not reached" : `${x} d`);

fetch("data.json").then((r) => r.json()).then((d) => { S = d; init(); });

function init() {
  $("asof").textContent = S.as_of;
  const m = S.matched["kernel debian:13 vs ubuntu:24.04"], mk = S.matched["kev debian:12 vs ubuntu:24.04"];
  const p = S.pairs["kernel debian:13 vs ubuntu:24.04"];
  $("lede").innerHTML =
    `Take the ${m.n.toLocaleString()} Linux kernel CVEs published since Debian 13 came out that both Debian 13 and ` +
    `Ubuntu 24.04 LTS were exposed to. Debian 13 shipped a fix in a median of <b>${days(m.a_curve.median)}</b>; ` +
    `Ubuntu 24.04 took <b>${days(m.b_curve.median)}</b>. Where both fixed the same CVE, Ubuntu was later ` +
    `${p.b_later.toLocaleString()} times out of ${p.n.toLocaleString()}. For actively exploited CVEs the gap is smaller: ` +
    `on the ${mk.n} both were exposed to, ${days(mk.a_curve.median)} for Debian 12 against ${days(mk.b_curve.median)} for Ubuntu 24.04.`;
  const f = S.matched_fedora, fm = (r) => days(f.curves[r].median).replace(/^1 d$/, "1 day").replace(/ d$/, " days"), k = S.kernel_reach;
  $("fedora").innerHTML =
    `<b>Is the newest kernel the safest?</b> It gets fixed soonest. Of the ${f.n.toLocaleString()} kernel CVEs that Fedora 44, ` +
    `Debian 13 and Ubuntu 26.04 were all exposed to, the median fix took ${fm("fedora:44")} on Fedora, ${fm("debian:13")} on Debian and ` +
    `${fm("ubuntu:26.04")} on Ubuntu. But new code brings its own bugs: since ${k.since}, ${k.only_a.toLocaleString()} kernel CVEs hit ` +
    `Fedora 44's kernels but not Debian 13's, against ${k.only_b.toLocaleString()} the other way round.`;
  tiles();
  document.querySelectorAll("#cohort button").forEach((b) => b.addEventListener("click", () => {
    cohort = b.dataset.c;
    document.querySelectorAll("#cohort button").forEach((x) => x.classList.toggle("on", x === b));
    render();
  }));
  pairs();
  openList();
  render();
  window.addEventListener("resize", () => render());
}

function tiles() {
  const L = S.labels, m = S.matched["kernel debian:13 vs ubuntu:24.04"];
  const items = [
    [days(m.a_curve.median), `${L["debian:13"]}: median days to fix a kernel CVE (matched set)`],
    [days(m.b_curve.median), `${L["ubuntu:24.04"]}: median days to fix the same kernel CVEs`],
    [pct(m.a_curve.fixed_30), `of those CVEs fixed within 30 days on ${L["debian:13"]}`],
    [pct(m.b_curve.fixed_30), `of those CVEs fixed within 30 days on ${L["ubuntu:24.04"]}`],
  ];
  $("tiles").innerHTML = items.map(([v, l]) => {
    const mm = /^(\d+) d$/.exec(v);
    return `<div class="tile"><div class="v">${mm ? `${mm[1]}<small> days</small>` : v}</div><div class="l">${l}</div></div>`;
  }).join("");
}

function chips(curves) {
  $("chips").innerHTML = ORDER.filter((r) => curves[r] && curves[r].curve).map((r) =>
    `<span class="chip ${on.has(r) ? "" : "off"}" data-r="${r}" role="checkbox" aria-checked="${on.has(r)}" tabindex="0">` +
    `<i style="background:${COLOR[r]}"></i>${S.labels[r]}</span>`).join("");
  document.querySelectorAll(".chip").forEach((c) => {
    const flip = () => { const r = c.dataset.r; on.has(r) ? on.delete(r) : on.add(r); render(); };
    c.addEventListener("click", flip);
    c.addEventListener("keydown", (ev) => { if (ev.key === " " || ev.key === "Enter") { ev.preventDefault(); flip(); } });
  });
}

function stepAt(curve, t) { // S(t) from [[t, s, lo, hi], ...]
  let s = 1;
  for (const [ti, si] of curve) { if (ti > t) break; s = si; }
  return s;
}

function curvesFor(c) {
  if (c === "fedora") return S.matched_fedora.curves;
  if (c !== "matched") return S[c];
  const m = S.matched["kernel debian:13 vs ubuntu:24.04"];
  return { "debian:13": m.a_curve, "ubuntu:24.04": m.b_curve };
}

function render() {
  const curves = curvesFor(cohort);
  (FIXED[cohort] || []).forEach((r) => on.add(r));
  chips(curves);
  const mm = S.matched["kernel debian:13 vs ubuntu:24.04"];
  $("charttitle").textContent = {
    matched: `Same ${mm.n.toLocaleString()} kernel CVEs, published since Debian 13's release, that both were exposed to`,
    fedora: `Same ${S.matched_fedora.n.toLocaleString()} kernel CVEs, published since ${S.matched_fedora.since}, that all three were exposed to`,
    kernel: "Kernel CVEs (kernel.org CNA, since Feb 2024): every CVE each release was exposed to",
    kev: "Actively exploited CVEs (CISA KEV), browsers excluded: share of (CVE, release) pairs fixed",
  }[cohort];
  $("chartsub").textContent = "Kaplan–Meier estimate; shaded band is the 95% confidence interval. CVEs still unfixed count as censored, not as fixed.";
  const rels = ORDER.filter((r) => on.has(r) && curves[r] && curves[r].curve);
  const box = $("chart");
  const W = Math.max(320, box.clientWidth || 900), H = Math.round(Math.min(460, Math.max(300, W * 0.48)));
  const m = { l: 46, r: W < 600 ? 12 : 190, t: 12, b: 38 };
  const w = W - m.l - m.r, h = H - m.t - m.b, X = XMAX[cohort];
  const sx = (t) => m.l + (Math.min(t, X) / X) * w, sy = (s) => m.t + s * h; // s = still unfixed
  let g = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${$("charttitle").textContent}">`;
  for (const s of [0, 0.25, 0.5, 0.75, 1]) {
    g += `<line x1="${m.l}" x2="${m.l + w}" y1="${sy(s)}" y2="${sy(s)}" stroke="#e4e3df"/>`;
    g += `<text x="${m.l - 8}" y="${sy(s) + 4}" text-anchor="end">${Math.round((1 - s) * 100)}%</text>`;
  }
  for (let t = 0; t <= X; t += X > 90 ? 30 : 10) g += `<text x="${sx(t)}" y="${m.t + h + 18}" text-anchor="middle">${t}</text>`;
  g += `<text x="${m.l + w / 2}" y="${H - 4}" text-anchor="middle">days since the CVE went public</text>`;
  const ends = [];
  for (const r of rels) {
    const c = curves[r].curve;
    let path = `M${sx(0)},${sy(1)}`, up = [], dn = [], s = 1, lo = 1, hi = 1, last = 0;
    up.push([0, 1]); dn.push([0, 1]);
    for (const [t, si, l, hh] of c) {
      if (t > X) break;
      path += ` L${sx(t)},${sy(s)} L${sx(t)},${sy(si)}`;
      up.push([t, lo], [t, l]); dn.push([t, hi], [t, hh]);
      s = si; lo = l; hi = hh; last = t;
    }
    path += ` L${sx(X)},${sy(s)}`;
    up.push([X, lo]); dn.push([X, hi]);
    const band = up.map(([t, v]) => `${sx(t)},${sy(v)}`).concat(dn.reverse().map(([t, v]) => `${sx(t)},${sy(v)}`)).join(" ");
    g += `<polygon points="${band}" fill="${COLOR[r]}" opacity="0.12"/>`;
    g += `<path d="${path}" fill="none" stroke="${COLOR[r]}" stroke-width="2" stroke-linejoin="round"/>`;
    ends.push({ y: sy(s), r, med: curves[r].median });
  }
  if (W >= 600) {
    ends.sort((a, b) => a.y - b.y);
    for (let i = 1; i < ends.length; i++) ends[i].y = Math.max(ends[i].y, ends[i - 1].y + 16);
    for (const e of ends) {
      g += `<rect x="${m.l + w + 8}" y="${e.y - 5}" width="10" height="10" rx="2" fill="${COLOR[e.r]}"/>`;
      g += `<text class="lab" x="${m.l + w + 22}" y="${e.y + 4}">${S.labels[e.r]} · median ${e.med ?? ">" + X} d</text>`;
    }
  }
  g += `<line id="xh" x1="0" x2="0" y1="${m.t}" y2="${m.t + h}" stroke="#52514e" stroke-dasharray="3 3" visibility="hidden"/>`;
  g += `<rect id="hit" x="${m.l}" y="${m.t}" width="${w}" height="${h}" fill="transparent"/>`;
  g += "</svg>";
  box.innerHTML = g;
  const hit = box.querySelector("#hit"), xh = box.querySelector("#xh"), tip = $("tip");
  const move = (ev) => {
    const rect = box.querySelector("svg").getBoundingClientRect();
    const px = (ev.clientX - rect.left) * (W / rect.width);
    const t = Math.max(0, Math.min(X, Math.round(((px - m.l) / w) * X)));
    xh.setAttribute("x1", sx(t)); xh.setAttribute("x2", sx(t)); xh.setAttribute("visibility", "visible");
    const rows = rels.map((r) => [r, 1 - stepAt(curves[r].curve, t)]).sort((a, b) => b[1] - a[1]);
    tip.innerHTML = `<b>day ${t}</b><br>` + rows.map(([r, f]) =>
      `<span class="sw" style="background:${COLOR[r]}"></span>${S.labels[r]}: ${pct(f)} fixed`).join("<br>");
    tip.style.display = "block";
    tip.style.left = Math.min(window.innerWidth - 230, ev.clientX + 14) + "px";
    tip.style.top = ev.clientY + 14 + "px";
  };
  hit.addEventListener("mousemove", move);
  hit.addEventListener("mouseleave", () => { tip.style.display = "none"; xh.setAttribute("visibility", "hidden"); });
  table(curves);
}

function table(curves) {
  const rows = ORDER.filter((r) => curves[r] && curves[r].n);
  $("table").innerHTML = `<table><thead><tr><th>Release</th><th>exposures</th><th>median (95% CI)</th>` +
    `<th>fixed in 7 d</th><th>30 d</th><th>90 d</th><th>still open</th></tr></thead><tbody>` +
    rows.map((r) => { const c = curves[r]; return `<tr><td>${S.labels[r]}</td><td>${c.n.toLocaleString()}</td>` +
      `<td>${days(c.median)} (${c.median_lo ?? "n/a"}–${c.median_hi ?? "n/a"})</td><td>${pct(c.fixed_7)}</td>` +
      `<td>${pct(c.fixed_30)}</td><td>${pct(c.fixed_90)}</td><td>${c.open.toLocaleString()}</td></tr>`; }).join("") +
    "</tbody></table>";
}

function pairs() {
  const L = S.labels;
  const rows = Object.entries(S.pairs).filter(([, v]) => v.n);
  $("pairs").innerHTML = `<table><thead><tr><th>comparison</th><th>CVEs</th><th>median gap</th>` +
    `<th>second later</th><th>same day</th><th>first later</th></tr></thead><tbody>` +
    rows.map(([k, v]) => {
      const [kind, a, , b] = k.split(" ");
      return `<tr><td>${kind === "kev" ? "exploited" : "kernel"}: ${L[a]} vs ${L[b]}</td><td>${v.n.toLocaleString()}</td>` +
        `<td>${v.median_diff > 0 ? "+" : ""}${v.median_diff} d</td><td>${v.b_later.toLocaleString()}</td>` +
        `<td>${v.same_day.toLocaleString()}</td><td>${v.a_later.toLocaleString()}</td></tr>`;
    }).join("") + "</tbody></table>";
}

function openList() {
  const rows = S.still_open_kev;
  $("open").innerHTML = rows.length ? `<table><thead><tr><th>CVE</th><th>release</th><th>packages</th>` +
    `<th>in KEV since</th><th>days public</th></tr></thead><tbody>` +
    rows.map((r) => `<tr><td><a href="https://nvd.nist.gov/vuln/detail/${r.cve}">${r.cve}</a></td>` +
      `<td>${S.labels[r.release]}</td><td style="text-align:left">${r.package}</td><td>${r.kev_added}</td>` +
      `<td>${r.days_open.toLocaleString()}</td></tr>`).join("") + "</tbody></table>" : "<p>None.</p>";
}
