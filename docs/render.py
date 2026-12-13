#!/usr/bin/env python3
"""Render docs/evidence/*.svg from recorded runs. No dependencies.

Inputs are the real artefacts produced by the commands in README: a trace TSV
from `aiprobe trace`, per-binary hit counts from `aiprobe sample`, and a
`compare` result. Re-run after measuring; nothing here is hand-drawn.
"""
import pathlib
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "docs" / "evidence"
INK = "#16161a"
DIM = "#8b8b93"
ACCENT = "#c4553b"
BG = "#faf8f4"

HEAD = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
    'viewBox="0 0 {w} {h}" font-family="ui-monospace,Menlo,Consolas,monospace">'
    f'<rect width="{{w}}" height="{{h}}" fill="{BG}"/>'
)
TITLE = '<text x="28" y="34" font-size="15" font-weight="700" fill="{ink}">{t}</text>'
SUB = '<text x="28" y="54" font-size="11" fill="{dim}">{s}</text>'


def frame(w, h, title, sub):
    head = HEAD.format(w=w, h=h)
    head += TITLE.format(ink=INK, t=title)
    head += SUB.format(dim=DIM, s=sub)
    return head


def curve():
    src = pathlib.Path(sys.argv[1])
    rows = [l.split("\t") for l in src.read_text().strip().splitlines() if l.strip()]
    steps = [(r[4], int(r[2]), int(r[3])) for r in rows]
    total = steps[0][2]

    W, H, L, R, T, B = 760, 340, 210, 40, 88, 52
    pw, ph = W - L - R, H - T - B
    s = frame(W, H, "Spoof curve on a bare home directory",
              f"one trace step per action — Class C found out of {total}")
    for i in range(total + 1):
        y = T + ph - (i / total) * ph
        s += f'<line x1="{L}" y1="{y:.1f}" x2="{L+pw}" y2="{y:.1f}" stroke="#e6e2da"/>'
        s += f'<text x="{L-10}" y="{y+4:.1f}" font-size="10" text-anchor="end" fill="{DIM}">{i}</text>'

    pts = []
    for i, (label, found, _) in enumerate(steps):
        x = L + (i / max(len(steps) - 1, 1)) * pw
        y = T + ph - (found / total) * ph
        pts.append((x, y))
    path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
    s += f'<path d="{path}" fill="none" stroke="{ACCENT}" stroke-width="2.4"/>'
    for (x, y), (label, found, _) in zip(pts, steps):
        s += f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{ACCENT}"/>'
        s += f'<text x="{x:.1f}" y="{y-12:.1f}" font-size="11" font-weight="700" text-anchor="middle" fill="{INK}">{found}</text>'
        anchor = "start" if x < L + 40 else "end" if x > L + pw - 40 else "middle"
        s += (f'<text x="{x:.1f}" y="{T+ph+20}" font-size="10" text-anchor="{anchor}" '
              f'fill="{DIM}" transform="rotate(-28 {x:.1f} {T+ph+20})">{label}</text>')
    s += "</svg>"
    pass
    (OUT / "spoof-curve.svg").write_text(s)


def bars():
    pairs = [l.split("|") for l in pathlib.Path(sys.argv[2]).read_text().strip().splitlines()]
    pairs = [p for p in pairs if len(p) == 2 and p[1].strip().isdigit()]
    pairs.sort(key=lambda p: int(p[1]))
    W = 700
    H = 96 + len(pairs) * 34
    L = 230
    s = frame(W, H, "False positives: probe hits per binary", "distinct Class C artifacts matched")
    mx = max(int(p[1]) for p in pairs) or 1
    scale = W - L - 60
    for i, (name, n) in enumerate(pairs):
        n = int(n)
        y = 82 + i * 34
        w = (n / mx) * scale
        colour = ACCENT if n else "#cfc9bf"
        s += f'<text x="{L-12}" y="{y+15}" font-size="11" text-anchor="end" fill="{INK}">{name}</text>'
        s += f'<rect x="{L}" y="{y}" width="{max(w,3):.1f}" height="21" fill="{colour}" rx="2"/>'
        s += f'<text x="{L+max(w,3)+8:.1f}" y="{y+15}" font-size="11" font-weight="700" fill="{INK}">{n}</text>'
    s += f'<text x="28" y="{H-14}" font-size="10" fill="{DIM}">linear scale, max {mx} · System32 binaries are the control group</text>'
    s += "</svg>"
    (OUT / "sample-hits.svg").write_text(s)


def compare():
    lines = pathlib.Path(sys.argv[3]).read_text().splitlines()
    a, b = lines[0].split()[-1], lines[1].split()[-1]
    a = a.rsplit("/", 1)[-1]
    b = b.rsplit("/", 1)[-1]
    shared = int(lines[2].split()[-1])
    only = [l.strip() for l in lines[lines.index([x for x in lines if "Only on" in x][0]) + 1:] if l.strip()]

    W, H = 640, 210 + len(only) * 20
    s = frame(W, H, "compare: which sandbox is weaker", "shared artifacts counted once, exclusive ones listed")
    s += f'<text x="28" y="92" font-size="12" fill="{INK}">sandbox A</text><text x="150" y="92" font-size="18" font-weight="700" fill="{INK}">{a}</text>'
    s += f'<text x="28" y="120" font-size="12" fill="{INK}">sandbox B</text><text x="150" y="120" font-size="18" font-weight="700" fill="{ACCENT}">{b}</text>'
    s += f'<text x="28" y="148" font-size="12" fill="{INK}">shared</text><text x="150" y="148" font-size="18" font-weight="700" fill="{DIM}">{shared}</text>'
    s += f'<text x="280" y="120" font-size="11" font-weight="700" fill="{ACCENT}">weaker host named by count</text>'
    s += f'<text x="280" y="148" font-size="11" fill="{DIM}">only on A:</text>'
    for i, o in enumerate(only):
        s += f'<text x="292" y="{168 + i * 20}" font-size="11" fill="{INK}">{o}</text>'
    s += "</svg>"
    (OUT / "compare.svg").write_text(s)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    curve()
    bars()
    compare()
    print("wrote", ", ".join(sorted(p.name for p in OUT.glob("*.svg"))))
