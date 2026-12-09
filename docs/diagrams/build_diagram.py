#!/usr/bin/env python3
"""Generates architecture.drawio (editable in diagrams.net) and architecture.png from ONE list of
boxes and arrows below, so the two files can't disagree. Edit the data, then re-run:

    python3 docs/diagrams/build_diagram.py          # needs node + playwright for the PNG
"""
import html
import os
import subprocess
import sys

OUT = os.path.dirname(os.path.abspath(__file__))
W, H = 1320, 800
BW, BH = 200, 84

# id: (x, y, w, h, kind, [text lines])      kinds set the colour: ci, ship, gated, cluster, ok, bad, ext
BOXES = {
    "dev":   (40, 90, BW, BH, "ci", ["Developer", "pre-commit: Gitleaks"]),
    "pr":    (300, 90, BW, BH, "ci", ["Pull request", "CODEOWNERS review"]),
    "gate":  (560, 90, BW + 40, BH, "ci", ["CI gate (security-scan)", "Semgrep, Checkov, Trivy,", "Gitleaks, then gate.py"]),
    "unit":  (860, 90, BW, BH, "ci", ["Fail-closed checks", "crashed scanner = red", "known findings asserted"]),
    "merge": (1090, 90, 190, BH, "ci", ["Merge to main", "(squash, signed by GitHub)"]),
    "build": (1090, 310, 190, BH, "ship", ["Build + push image", "to GHCR, by digest"]),
    "scan":  (830, 310, BW, BH, "ship", ["Scan the pushed digest", "Trivy + gate-policy.json", "(fails before sign)"]),
    "sbom":  (570, 310, BW, BH, "ship", ["SBOM (Syft)", "CycloneDX, saved as artifact"]),
    "sign":  (310, 310, BW, BH, "gated", ["Cosign keyless sign", "+ SBOM attestation", "OFF until repo is public"]),
    "slsa":  (50, 310, BW, BH, "gated", ["SLSA provenance", "slsa-github-generator", "OFF until repo is public"]),
    "sigstore": (310, 195, BW, 60, "ext", ["Sigstore", "Fulcio identity + public Rekor log"]),
    "reg":   (50, 490, BW, BH, "ship", ["GHCR package", "image + signature +", "provenance + SBOM"]),
    "kyv":   (330, 480, 330, 104, "cluster", ["Kyverno admission policy", "Check 1: signed by build-image.yml@main", "Check 2: provenance signed by", "slsa-github-generator, from this repo"]),
    "pod":   (395, 650, 200, BH, "cluster", ["Pod create request", "(kind / any cluster)"]),
    "ok":    (820, 455, 200, 70, "ok", ["Admitted", "verified digest runs"]),
    "bad":   (820, 590, 200, 70, "bad", ["Rejected", "unsigned or wrong identity"]),
}
# from, to, label, dashed
ARROWS = [
    ("dev", "pr", "", False), ("pr", "gate", "", False), ("gate", "unit", "", False),
    ("unit", "merge", "", False), ("merge", "build", "push to main only", False),
    ("build", "scan", "", False), ("scan", "sbom", "", False), ("sbom", "sign", "", False),
    ("sign", "slsa", "", False), ("sign", "sigstore", "OIDC identity", True),
    ("slsa", "reg", "", False), ("pod", "kyv", "", False), ("reg", "kyv", "verify", True),
    ("kyv", "ok", "both pass", False), ("kyv", "bad", "either fails", False),
]
COLORS = {  # fill, stroke
    "ci": ("#dae8fc", "#6c8ebf"), "ship": ("#d5e8d4", "#82b366"), "gated": ("#fff2cc", "#d6b656"),
    "cluster": ("#e1d5e7", "#9673a6"), "ok": ("#d5e8d4", "#2e7d32"), "bad": ("#f8cecc", "#b85450"),
    "ext": ("#f5f5f5", "#666666"),
}
TITLE = "secure-pipeline-template: from pull request to a verified running image"
BYLINE = "secure-pipeline-template \u00b7 James Musiitwa \u00b7 Apache-2.0"
NOTE = "Dashed amber = built but switched off (keyless signing writes to the public Rekor log). Reference implementation, not a product."


def centre(b):
    x, y, w, h = BOXES[b][:4]
    return x + w / 2, y + h / 2


def edge_point(b, tx, ty):
    """Where a line from the centre of box b toward (tx, ty) leaves the box outline."""
    x, y, w, h = BOXES[b][:4]
    cx, cy = x + w / 2, y + h / 2
    dx, dy = tx - cx, ty - cy
    if dx == 0 and dy == 0:
        return cx, cy
    sx = (w / 2) / abs(dx) if dx else float("inf")
    sy = (h / 2) / abs(dy) if dy else float("inf")
    s = min(sx, sy)
    return cx + dx * s, cy + dy * s


def svg():
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
         'font-family="Helvetica, Arial, sans-serif">',
         '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
         'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#444"/></marker></defs>',
         f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
         f'<text x="40" y="38" font-size="22" font-weight="bold" fill="#222">{html.escape(TITLE)}</text>']
    for x, y, label in [(40, 78, "1. Pull request"), (40, 298, "2. Ship (main only)"), (330, 468, "3. Run (admission)")]:
        o.append(f'<text x="{x}" y="{y}" font-size="13" fill="#888" font-weight="bold">{label}</text>')
    for a, b, label, dashed in ARROWS:
        (ax, ay), (bx, by) = centre(a), centre(b)
        p1, p2 = edge_point(a, bx, by), edge_point(b, ax, ay)
        dash = ' stroke-dasharray="6,4"' if dashed else ""
        o.append(f'<line x1="{p1[0]:.0f}" y1="{p1[1]:.0f}" x2="{p2[0]:.0f}" y2="{p2[1]:.0f}" stroke="#444" '
                 f'stroke-width="2"{dash} marker-end="url(#a)"/>')
        if label:
            mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
            tw = len(label) * 6.6 + 8  # approx text width at 12px, plus padding
            o.append(f'<rect x="{mx - tw / 2:.0f}" y="{my - 20:.0f}" width="{tw:.0f}" height="18" fill="#ffffff"/>')
            o.append(f'<text x="{mx:.0f}" y="{my - 6:.0f}" font-size="12" fill="#444" text-anchor="middle">'
                     f'{html.escape(label)}</text>')
    for bid, (x, y, w, h, kind, lines) in BOXES.items():
        fill, stroke = COLORS[kind]
        dash = ' stroke-dasharray="7,4"' if kind == "gated" else ""
        o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" '
                 f'stroke-width="2"{dash}/>')
        n = len(lines)
        top = y + h / 2 - (n - 1) * 9 + 5
        for i, t in enumerate(lines):
            weight = "bold" if i == 0 else "normal"
            size = 14 if i == 0 else 12
            o.append(f'<text x="{x + w / 2}" y="{top + i * 18:.0f}" font-size="{size}" font-weight="{weight}" '
                     f'text-anchor="middle" fill="#222">{html.escape(t)}</text>')
    o.append(f'<text x="40" y="{H - 24}" font-size="12" fill="#666">{html.escape(NOTE)}</text>')
    o.append(f'<text x="{W - 40}" y="{H - 8}" font-size="11" fill="#999" text-anchor="end">{html.escape(BYLINE)}</text>')
    o.append("</svg>")
    return "\n".join(o)


def drawio():
    cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
    for bid, (x, y, w, h, kind, lines) in BOXES.items():
        fill, stroke = COLORS[kind]
        dash = "dashed=1;" if kind == "gated" else ""
        value = html.escape("<b>" + lines[0] + "</b><br>" + "<br>".join(lines[1:]), quote=True)
        style = (f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=2;"
                 f"{dash}fontSize=12;")
        cells.append(f'<mxCell id="{bid}" value="{value}" style="{style}" vertex="1" parent="1">'
                     f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
    for i, (a, b, label, dashed) in enumerate(ARROWS):
        dash = "dashed=1;" if dashed else ""
        style = f"endArrow=block;html=1;strokeWidth=2;strokeColor=#444444;labelBackgroundColor=#ffffff;{dash}"
        cells.append(f'<mxCell id="e{i}" value="{html.escape(label)}" style="{style}" edge="1" parent="1" '
                     f'source="{a}" target="{b}"><mxGeometry relative="1" as="geometry"/></mxCell>')
    cells.append('<mxCell id="byline" value="%s" style="text;html=1;align=right;fontSize=11;fontColor=#999999;" '
                 'vertex="1" parent="1"><mxGeometry x="%d" y="%d" width="420" height="18" as="geometry"/></mxCell>'
                 % (html.escape(BYLINE), W - 460, H - 24))
    return ('<mxfile host="app.diagrams.net"><diagram name="architecture" id="arch">'
            f'<mxGraphModel dx="{W}" dy="{H}" grid="1" gridSize="10" page="1" pageWidth="{W}" pageHeight="{H}">'
            "<root>" + "".join(cells) + "</root></mxGraphModel></diagram></mxfile>\n")


def render_png(svg_path, png_path):
    js = ("const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();"
          f"const p=await b.newPage({{viewport:{{width:{W},height:{H}}},deviceScaleFactor:2}});"
          f"await p.goto('file://{svg_path}');await p.screenshot({{path:'{png_path}'}});await b.close();}})();")
    subprocess.run(["node", "-e", js], check=True)


if __name__ == "__main__":
    svg_path = os.path.join(OUT, "architecture.svg")
    with open(svg_path, "w", encoding="utf-8") as fh:
        fh.write(svg())
    with open(os.path.join(OUT, "architecture.drawio"), "w", encoding="utf-8") as fh:
        fh.write(drawio())
    render_png(svg_path, os.path.join(OUT, "architecture.png"))
    os.remove(svg_path)
    print("wrote architecture.drawio and architecture.png")
