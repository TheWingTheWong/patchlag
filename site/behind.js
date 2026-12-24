"use strict";
// The check command, and the "fixed elsewhere, still open here" list from data.json.

(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  $("copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("cmd").textContent); $("copy").textContent = "Copied"; }
    catch { getSelection().selectAllChildren($("cmd")); $("copy").textContent = "Press Ctrl+C"; }
    setTimeout(() => { $("copy").textContent = "Copy"; }, 1800);
  });
  fetch("sample.txt").then((r) => (r.ok ? r.text() : Promise.reject())).then((t) => { $("sample").textContent = t.trim(); })
    .catch(() => $("sample").remove());

  const reach = (v) => !v ? "" : v.includes("AV:N") ? (v.includes("PR:N") ? "network, no login" : "network, with login")
    : v.includes("AV:A") ? "local network or radio" : v.includes("AV:P") ? "physical access" : "local";

  fetch("data.json").then((r) => r.json()).then((S) => {
    const B = S.behind || {}, L = S.labels;
    const rels = Object.keys(B).filter((r) => B[r].severe);
    if (!rels.length) return;
    rels.sort((a, b) => b.split(":")[0].localeCompare(a.split(":")[0]) || a.localeCompare(b));
    const show = (rel) => {
      const b = B[rel], file = "feed/v1/behind/" + rel.replace(":", "-");
      document.querySelectorAll("#behindtabs button").forEach((x) => x.classList.toggle("on", x.dataset.r === rel));
      $("behindline").innerHTML = `<b>${L[rel]}</b> has ${b.open.toLocaleString()} open kernel CVEs. Another distribution has fixed ` +
        `${b.behind.toLocaleString()} of them, and <b>${b.severe.toLocaleString()} of those are severe</b>. ` +
        `Get the full list as <a href="${file}.json">JSON</a> or follow new ones by <a href="${file}.xml">RSS</a>.`;
      $("behindtable").innerHTML = "<table><thead><tr><th>CVE</th><th>bug</th><th>score</th><th>reach</th><th>already fixed by</th><th>days behind</th></tr></thead><tbody>" +
        b.top.map((r) => `<tr><td><a href="https://www.cve.org/CVERecord?id=${r.cve}">${r.cve}</a>${r.exploited ? " <b>exploited</b>" : ""}</td>` +
          `<td>${esc(r.title)}</td><td>${r.score ?? "n/a"}</td><td>${reach(r.vector)}</td>` +
          `<td>${r.fixed_elsewhere.map(([k, d]) => `<span title="${d}">${L[k] || k}</span>`).join(", ")}<br><small>first on ${r.fixed_elsewhere[0][1]}</small></td><td>${r.days_behind}</td></tr>`).join("") + "</tbody></table>";
    };
    $("behindtabs").innerHTML = rels.map((r) => `<button type="button" data-r="${r}">${L[r]}</button>`).join("");
    document.querySelectorAll("#behindtabs button").forEach((x) => x.addEventListener("click", () => show(x.dataset.r)));
    $("behind").hidden = false;
    show(rels.includes("ubuntu:24.04") ? "ubuntu:24.04" : rels[0]);
  });
})();
