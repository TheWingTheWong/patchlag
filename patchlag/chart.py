"""Static SVG of the Kaplan-Meier curves (for the README; the site draws its own).

Curves show the share of exposures still UNFIXED t days after disclosure.
Palette: validated categorical slots (see README), direct labels at the
right edge so identity never rests on color alone.
"""

from __future__ import annotations

from html import escape

# Same release -> colour map as the site: colour follows the release, never its rank.
COLOR = {"debian:12": "#2a78d6", "ubuntu:22.04": "#eb6834", "rhel:9": "#1baf7a", "ubuntu:24.04": "#eda100",
         "ubuntu:26.04": "#e87ba4", "rhel:8": "#008300", "debian:13": "#6250d6", "rhel:10": "#e34948",
         "fedora:44": "#0f8ea3", "fedora:45": "#7d6149"}
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"


def km_svg(panels: list[dict], labels: dict, title: str, subtitle: str, width: int = 1100) -> str:
    """panels: [{'title', 'curves': {release: summary}, 'releases': [...], 'xmax': days}]"""
    pw, ph = (width - 80) // len(panels), 360
    top, left, bottom = 112, 54, 46
    h = top + ph + bottom + 20
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{h}" viewBox="0 0 {width} {h}" '
           f'font-family="-apple-system, Segoe UI, Helvetica, Arial, sans-serif">',
           f'<rect width="{width}" height="{h}" fill="{SURFACE}"/>',
           f'<text x="24" y="34" font-size="21" font-weight="600" fill="{INK}">{escape(title)}</text>',
           f'<text x="24" y="58" font-size="14" fill="{INK2}">{escape(subtitle)}</text>']
    for pi, p in enumerate(panels):
        x0 = 24 + pi * (pw + 32) + left
        w = pw - left - 175
        xmax = p["xmax"]
        sx = lambda t: x0 + min(t, xmax) / xmax * w
        sy = lambda s: top + s * ph  # s = still unfixed; plot share fixed rising
        out.append(f'<text x="{x0}" y="{top - 14}" font-size="15" font-weight="600" fill="{INK}">{escape(p["title"])}</text>')
        for s in (0, 0.25, 0.5, 0.75, 1.0):
            y = sy(s)
            out.append(f'<line x1="{x0}" x2="{x0 + w}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
            out.append(f'<text x="{x0 - 8}" y="{y + 4:.1f}" font-size="12" fill="{INK2}" text-anchor="end">{int((1 - s) * 100)}%</text>')
        for t in p["ticks"]:
            out.append(f'<text x="{sx(t):.1f}" y="{top + ph + 20}" font-size="12" fill="{INK2}" text-anchor="middle">{t}</text>')
        out.append(f'<text x="{x0 + w / 2:.1f}" y="{top + ph + 40}" font-size="12" fill="{INK2}" text-anchor="middle">days since the CVE went public</text>')
        if pi == 0:
            out.append(f'<text x="{x0 - 44}" y="{top + ph / 2:.1f}" font-size="12" fill="{INK2}" text-anchor="middle" '
                       f'transform="rotate(-90 {x0 - 44} {top + ph / 2:.1f})">share fixed</text>')
        ends = []
        for ri, rel in enumerate(p["releases"]):
            c = p["curves"].get(rel)
            if not c or "curve" not in c:
                continue
            color = COLOR.get(rel, "#52514e")
            pts = [(0, 1.0)]
            for t, s, _, _ in c["curve"]:
                if t > xmax:
                    break
                pts.append((t, pts[-1][1]))
                pts.append((t, s))
            pts.append((xmax, pts[-1][1]))
            d = "M" + " L".join(f"{sx(t):.1f},{sy(s):.1f}" for t, s in pts)
            out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round"/>')
            med = c.get("median")
            ends.append([sy(pts[-1][1]), color, f'{labels.get(rel, rel)}  ·  median {med if med is not None else ">" + str(xmax)}d'])
        ends.sort()
        for i in range(1, len(ends)):  # keep labels 15px apart
            ends[i][0] = max(ends[i][0], ends[i - 1][0] + 15)
        for y, color, text in ends:
            out.append(f'<rect x="{x0 + w + 6}" y="{y - 5:.1f}" width="10" height="10" rx="2" fill="{color}"/>')
            out.append(f'<text x="{x0 + w + 20}" y="{y + 4:.1f}" font-size="12" fill="{INK}">{escape(text)}</text>')
    out.append("</svg>")
    return "\n".join(out)
