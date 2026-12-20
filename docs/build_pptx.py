#!/usr/bin/env python3
"""Build docs/OnionLeak_Slides.pptx mirroring the claude.ai slide deck (light theme, 16:9).

    python docs/build_pptx.py
"""
import pathlib
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.oxml.ns import qn
import copy

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMG = str(ROOT / "docs/slides/images")

BG = RGBColor(0xFD, 0xFB, 0xF7)
BG2 = RGBColor(0xF3, 0xEF, 0xFD)
INK = RGBColor(0x1A, 0x1A, 0x2E)
MUTED = RGBColor(0x5B, 0x5F, 0x77)
PURPLE = RGBColor(0x7C, 0x3A, 0xED)
PURPLE_DEEP = RGBColor(0x5B, 0x21, 0xB6)
CORAL = RGBColor(0xFF, 0x6B, 0x57)
CORAL_DEEP = RGBColor(0xC2, 0x41, 0x0C)
TEAL = RGBColor(0x0D, 0x94, 0x88)
GREEN = RGBColor(0x15, 0x80, 0x3D)
RED = RGBColor(0xB9, 0x1C, 0x1C)
AMBER = RGBColor(0xB4, 0x53, 0x09)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
LINE = RGBColor(0xE4, 0xE1, 0xEC)

EMU_W, EMU_H = Inches(13.333), Inches(7.5)

prs = Presentation()
prs.slide_width = EMU_W
prs.slide_height = EMU_H
BLANK = prs.slide_layouts[6]


def add_slide(bg=BG):
    s = prs.slides.add_slide(BLANK)
    fill = s.background.fill
    fill.solid()
    fill.fore_color.rgb = bg
    return s


def no_line(shape):
    shape.line.fill.background()


def box(s, l, t, w, h, fill=None, line=None, radius=None, shadow=False):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    sp = s.shapes.add_shape(shape_type, Inches(l), Inches(t), Inches(w), Inches(h))
    if radius:
        try:
            sp.adjustments[0] = radius
        except Exception:
            pass
    if fill is None:
        sp.fill.background()
    else:
        sp.fill.solid()
        sp.fill.fore_color.rgb = fill
    if line is None:
        no_line(sp)
    else:
        sp.line.color.rgb = line
        sp.line.width = Pt(1)
    sp.shadow.inherit = False
    if shadow:
        el = sp.shadow._element
        # simple outer shadow via xml for a soft card look
        spPr = sp.fill._xPr.getparent()
    return sp


def text(s, l, t, w, h, runs, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, line_spacing=1.0, space_after=0):
    """runs: list of paragraphs, each a list of (text, size, color, bold, font) tuples, or a single tuple for one-run paragraphs."""
    tb = s.shapes.add_textbox(Inches(l), Inches(t), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = 0; tf.margin_right = 0; tf.margin_top = 0; tf.margin_bottom = 0
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        p.space_after = Pt(space_after)
        if isinstance(para, tuple):
            para = [para]
        for (txt, size, color, bold, font) in para:
            r = p.add_run()
            r.text = txt
            r.font.size = Pt(size)
            r.font.color.rgb = color
            r.font.bold = bold
            r.font.name = font
    return tb


HEAD = "Georgia"  # closest built-in serif-ish bold display stand-in isn't ideal; use a clean sans instead
HEAD = "Arial"
BODY = "Arial"
MONO = "Consolas"

M = 0.9  # slide margin inches (scaled down from the 128px/1920px web margin)


def eyebrow(s, label, color=PURPLE_DEEP, dot=CORAL):
    dotshape = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(M), Inches(0.62), Inches(0.1), Inches(0.1))
    dotshape.fill.solid(); dotshape.fill.fore_color.rgb = dot; no_line(dotshape)
    text(s, M + 0.22, M - 0.32, 8, 0.4, [[(label, 13, color, True, MONO)]])


def footer(s, left_txt, right_txt):
    text(s, M, 7.05, 6, 0.3, [[(left_txt, 10, MUTED, False, MONO)]])
    text(s, 13.333 - M - 3, 7.05, 3, 0.3, [[(right_txt, 10, MUTED, False, MONO)]], align=PP_ALIGN.RIGHT)


def presenter_tag(s, name):
    text(s, 13.333 - M - 3, 0.55, 3, 0.5,
         [[("PRESENTER", 10, PURPLE_DEEP, False, MONO)], [(name, 15, INK, True, BODY)]],
         align=PP_ALIGN.RIGHT)


def card(s, l, t, w, h, accent=None, radius=0.08):
    sp = box(s, l, t, w, h, fill=WHITE, line=LINE, radius=radius)
    if accent:
        strip = box(s, l, t, w, 0.06, fill=accent, radius=0)
    return sp


def pill(s, l, t, w, h, label, fg=PURPLE_DEEP, bg=RGBColor(0xEF, 0xE7, 0xFD)):
    sp = box(s, l, t, w, h, fill=bg, radius=0.5)
    text(s, l, t, w, h, [[(label, 11, fg, True, MONO)]], align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)


def badge(s, l, t, w, h, label, fg, bg):
    sp = box(s, l, t, w, h, fill=bg, radius=0.5)
    text(s, l, t, w, h, [[(label, 11, fg, True, MONO)]], align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)


def picture(s, path, l, t, w=None, h=None):
    return s.shapes.add_picture(path, Inches(l), Inches(t), Inches(w) if w else None, Inches(h) if h else None)


def title(s, txt_, l=M, t=1.05, w=11.5, size=40):
    text(s, l, t, w, 1.4, [[(txt_, size, INK, True, HEAD)]], line_spacing=1.02)


# ---------------------------------------------------------------- 1. COVER
s = add_slide()
eyebrow(s, "BUILT BY TEAM ONIONLEAK")
text(s, M, 1.1, 10, 1.6, [[("Onion", 68, INK, True, HEAD), ("Leak", 68, PURPLE, True, HEAD)]])
text(s, M, 2.35, 10.5, 0.8,
     [[("An information-disclosure and attack-surface scanner for Tor v3 onion services — built from "
        "scratch to replace a broken, unmaintained OnionScan.", 16, MUTED, False, BODY)]], line_spacing=1.2)

team = [("Rubas Ali", "Part 1 · Architecture & Lab", PURPLE), ("Umar Farooq", "Part 2 · Problem & Limits", CORAL_DEEP), ("Awad Ahmed", "Part 3 · Results & Evaluation", TEAL)]
cx = M
for name, role, accent in team:
    w = 3.6
    card(s, cx, 4.35, w, 1.05, accent=accent, radius=0.12)
    text(s, cx + 0.28, 4.48, w - 0.5, 0.4, [[(name, 15, INK, True, HEAD)]])
    text(s, cx + 0.28, 4.86, w - 0.5, 0.4, [[(role, 10, accent if accent != PURPLE else PURPLE_DEEP, False, MONO)]])
    cx += w + 0.25
footer(s, "Instructor: Iram Fatima Hashmi", "Tor v3 · info-disclosure scanner")

# ---------------------------------------------------------------- 2. AGENDA
s = add_slide(BG2)
eyebrow(s, "AGENDA")
title(s, "Three presenters, three parts", size=36)
parts = [
    ("Part 1 · Rubas Ali", "How it's built", "The scan pipeline, the six modules, and the live Tor lab we tested against.", PURPLE, PURPLE_DEEP),
    ("Part 2 · Umar Farooq", "Why it's needed", "The problem, the documented gap in OnionScan, and an honest look at our limits.", CORAL, CORAL_DEEP),
    ("Part 3 · Awad Ahmed", "What it found", "Live findings, evaluation against ground truth, and the new CVE/favicon/trend features.", TEAL, TEAL),
]
cx = M
for label, h3, p, accent, pillfg in parts:
    w = 3.6
    card(s, cx, 2.3, w, 3.6, accent=accent, radius=0.08)
    pill(s, cx + 0.28, 2.55, w - 0.56, 0.4, label, fg=pillfg, bg=WHITE)
    text(s, cx + 0.28, 3.1, w - 0.56, 0.5, [[(h3, 18, INK, True, HEAD)]])
    text(s, cx + 0.28, 3.65, w - 0.56, 2.0, [[(p, 13, MUTED, False, BODY)]], line_spacing=1.25)
    cx += w + 0.25
footer(s, "OnionLeak", "2 / 15")

# ------------------------------------------------- 3. ARCHITECTURE (Rubas)
s = add_slide()
presenter_tag(s, "Rubas Ali")
eyebrow(s, "PART 1 · RUBAS ALI")
title(s, "The scan pipeline", size=36)
steps = [
    ("01", "Input & validate", "v3 regex and the embedded SHA3 checksum are checked before anything is sent.", PURPLE, PURPLE_DEEP),
    ("02", "Tor check", "SOCKS5 handshake with 127.0.0.1:9050 before any probe is sent.", CORAL, CORAL_DEEP),
    ("03", "Session", "One socks5h:// session; DNS resolved inside Tor; 3 retries, back-off.", TEAL, TEAL),
    ("04", "Modules", "6 modules share a context: soft-404 baseline, capped crawl (8 pages).", PURPLE, PURPLE_DEEP),
    ("05", "Score & report", "Correlate across targets, score 0-100, write terminal/JSON/HTML.", CORAL, CORAL_DEEP),
]
cx = M
w = (13.333 - 2 * M - 4 * 0.2) / 5
for num, h3, p, accent, numcolor in steps:
    card(s, cx, 2.3, w, 3.6, accent=accent, radius=0.08)
    text(s, cx + 0.18, 2.5, w - 0.36, 0.4, [[(num, 13, numcolor, True, MONO)]])
    text(s, cx + 0.18, 2.95, w - 0.36, 0.7, [[(h3, 14, INK, True, HEAD)]], line_spacing=1.05)
    text(s, cx + 0.18, 3.65, w - 0.36, 2.1, [[(p, 11, MUTED, False, BODY)]], line_spacing=1.25)
    cx += w + 0.2
footer(s, "OnionLeak · Part 1 Rubas Ali", "3 / 15")

# ------------------------------------------------- 4. MODULES (Rubas)
s = add_slide(BG2)
presenter_tag(s, "Rubas Ali")
eyebrow(s, "PART 1 · RUBAS ALI")
title(s, "Six modules, one context", size=36)
rows = [
    ("status", "Apache /server-status, Nginx /stub_status — extracts leaked IPs & hostnames", "High", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("headers", "Server, X-Powered-By, X-AspNet-Version, Via, default error footers", "Medium", AMBER, RGBColor(0xFC, 0xF1, 0xE3)),
    ("tracking", "Google Analytics, GTM, AdSense, site-verification IDs linking to clearnet accounts", "High", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("files", ".git, .env, backups, .htpasswd, phpinfo, directory listings", "Critical", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("content", "Emails, PGP keys, EXIF GPS/device metadata, Bitcoin/Ethereum/Monero addresses", "High", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("correlate", "Page similarity, shared tracking IDs/wallets/emails, and a shared favicon hash", "Info", PURPLE_DEEP, RGBColor(0xEF, 0xE7, 0xFD)),
]
card(s, M, 2.1, 13.333 - 2 * M, 4.5, radius=0.05)
ty = 2.35
colw = [1.8, 8.2, 1.6]
colx = [M + 0.35, M + 2.2, M + 10.6]
for i, (mod, desc, sev, fg, bg) in enumerate(rows):
    text(s, colx[0], ty, colw[0], 0.6, [[(mod, 15, INK, True, MONO)]])
    text(s, colx[1], ty, colw[1], 0.6, [[(desc, 12.5, MUTED, False, BODY)]], line_spacing=1.1)
    badge(s, colx[2], ty + 0.02, 1.6, 0.35, sev, fg, bg)
    ty += 0.7
footer(s, "OnionLeak · Part 1 Rubas Ali", "4 / 15")

# ------------------------------------------------- 5. LAB SETUP (Rubas)
s = add_slide()
presenter_tag(s, "Rubas Ali")
eyebrow(s, "PART 1 · RUBAS ALI")
title(s, "The lab: ground truth we can check against", size=32, w=12)
card(s, M, 2.3, 4.6, 4.4, radius=0.08)
text(s, M + 0.3, 2.55, 4.0, 0.4, [[("live Tor network", 11, PURPLE_DEEP, False, MONO)]], align=PP_ALIGN.CENTER)
badge(s, M + 1.0, 3.6, 2.6, 0.55, "Tor hidden-service relay", INK, RGBColor(0xEF, 0xE7, 0xFD))
text(s, M + 0.3, 4.35, 4.0, 0.4, [[("internal Docker net · no published ports", 9.5, MUTED, False, MONO)]], align=PP_ALIGN.CENTER)
badge(s, M + 0.25, 5.0, 1.35, 0.7, "svc-apache\n-leaky", RED, RGBColor(0xFC, 0xE8, 0xE8))
badge(s, M + 1.7, 5.0, 1.35, 0.7, "svc-nginx\n-leaky", RED, RGBColor(0xFC, 0xE8, 0xE8))
badge(s, M + 3.15, 5.0, 1.35, 0.7, "svc-hardened\n(control)", GREEN, RGBColor(0xE4, 0xF4, 0xE9))
svc = [
    ("svc-apache-leaky", "4 planted leaks", "mod_status IP leak · exposed .git · version banner · EXIF GPS photo, plus a vhost trap", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("svc-nginx-leaky", "5 planted leaks", "stub_status · GA + AdSense IDs · exposed .env · version banner · reused Bitcoin address", RED, RGBColor(0xFC, 0xE8, 0xE8)),
    ("svc-hardened", "0 findings", "status off, server_tokens off, no analytics, metadata stripped — our false-positive control", GREEN, RGBColor(0xE4, 0xF4, 0xE9)),
]
ty = 2.3
for name, tag, desc, fg, bg in svc:
    card(s, 5.9, ty, 6.5, 1.3, radius=0.1)
    text(s, 6.15, ty + 0.15, 4.0, 0.4, [[(name, 15, INK, True, HEAD)]])
    badge(s, 10.9, ty + 0.17, 1.3, 0.35, tag, fg, bg)
    text(s, 6.15, ty + 0.58, 6.0, 0.65, [[(desc, 10.5, MUTED, False, BODY)]], line_spacing=1.15)
    ty += 1.5
footer(s, "OnionLeak · Part 1 Rubas Ali", "5 / 15")

# ------------------------------------------------- 6. PROBLEM (Umar)
s = add_slide()
presenter_tag(s, "Umar Farooq")
eyebrow(s, "PART 2 · UMAR FAROOQ")
title(s, "Tor hides the server. Small mistakes undo that.", size=32, w=12)
card(s, M, 2.3, 6.0, 4.4, radius=0.08)
text(s, M + 0.35, 2.6, 5.3, 1.6,
     [[("A status page listing the real IP. The same analytics ID as the operator's clearnet site. "
        "Version banners. An exposed .git folder. GPS metadata left in a photo.", 14.5, INK, False, BODY)]], line_spacing=1.3)
text(s, M + 0.35, 4.3, 5.3, 1.6,
     [[("Any one of these can unmask who runs a hidden service — a journalist's mirror, a SecureDrop "
        "instance, a privacy provider.", 13.5, MUTED, False, BODY)]], line_spacing=1.3)
card(s, 7.3, 2.3, 5.1, 4.4, accent=PURPLE, radius=0.08)
text(s, 7.3, 2.6, 5.1, 1.0, [[("14,993", 42, PURPLE, True, HEAD)]], align=PP_ALIGN.CENTER)
text(s, 7.3, 3.4, 5.1, 0.4, [[("onion sites scanned (Jin et al., 2024)", 11, MUTED, False, MONO)]], align=PP_ALIGN.CENTER)
text(s, 7.3, 4.2, 5.1, 0.7, [[("664", 26, GREEN, True, HEAD), (" tracking codes", 13, MUTED, False, BODY)]], align=PP_ALIGN.CENTER)
text(s, 7.3, 4.9, 5.1, 0.7, [[("497", 26, GREEN, True, HEAD), (" status pages open", 13, MUTED, False, BODY)]], align=PP_ALIGN.CENTER)
footer(s, "OnionLeak · Part 2 Umar Farooq", "6 / 15")

# ------------------------------------------------- 7. ONIONSCAN GAP (Umar)
s = add_slide(BG2)
presenter_tag(s, "Umar Farooq")
eyebrow(s, "PART 2 · UMAR FAROOQ")
title(s, "Why not just use OnionScan?", size=36)
gaps = [
    ("1", "Rejects v3 (56-char) addresses, only accepts v2", "fixed"),
    ("2", "v2 unreachable since Oct 2021 — no live targets", "fixed"),
    ("3", "Needs Go 1.6/1.7 and deprecated go get — fails to build today", "pip install"),
    ("4", "Unmaintained since 2017; v3 forks incomplete or removed", "maintained"),
    ("5", "Only Apache /server-status; no Nginx, .git, .env, TLS", "6 modules"),
    ("6", "Reports raw hostnames; internal vhosts look like real domains", "downgraded"),
]
card(s, M, 2.0, 13.333 - 2 * M, 4.7, radius=0.05)
ty = 2.25
for num, desc, fixed in gaps:
    text(s, M + 0.3, ty, 0.5, 0.55, [[(num, 13, MUTED, True, MONO)]])
    text(s, M + 0.9, ty, 9.3, 0.6, [[(desc, 13, INK, False, BODY)]], line_spacing=1.1)
    badge(s, M + 10.5, ty + 0.02, 1.9, 0.4, fixed, GREEN, RGBColor(0xE4, 0xF4, 0xE9))
    ty += 0.75
footer(s, "OnionLeak · Part 2 Umar Farooq", "7 / 15")

# ------------------------------------------------- 8. LIVE SCAN (Umar)
s = add_slide()
presenter_tag(s, "Umar Farooq")
eyebrow(s, "PART 2 · UMAR FAROOQ")
title(s, "Every request, through a real Tor circuit", size=32, w=12)
picture(s, f"{IMG}/termlog.png", M, 2.3, w=5.2)
text(s, 6.9, 2.4, 5.5, 1.0,
     [[("Each line is one probe, routed through ", 14, MUTED, False, BODY), ("socks5h://127.0.0.1:9050", 13, INK, True, MONO),
       (" — module, path, HTTP status, elapsed time.", 14, MUTED, False, BODY)]], line_spacing=1.25)
card(s, 6.9, 3.6, 2.5, 1.15, radius=0.1)
text(s, 7.1, 3.72, 2.1, 0.4, [[("median request", 10, MUTED, False, MONO)]])
text(s, 7.1, 4.02, 2.1, 0.6, [[("0.8s", 26, INK, True, HEAD)]])
card(s, 9.6, 3.6, 2.8, 1.15, radius=0.1)
text(s, 9.8, 3.72, 2.5, 0.4, [[("slowest (first load)", 10, MUTED, False, MONO)]])
text(s, 9.8, 4.02, 2.5, 0.6, [[("20.1s", 26, INK, True, HEAD)]])
text(s, 6.9, 5.0, 5.5, 1.2,
     [[("Request times of several seconds are the signature of real three-hop Tor circuits — not a mock, "
        "not a local HTTP call.", 13, MUTED, False, BODY)]], line_spacing=1.25)
footer(s, "OnionLeak · Part 2 Umar Farooq", "8 / 15")

# ------------------------------------------------- 9. LIMITATIONS (Umar)
s = add_slide(BG2)
presenter_tag(s, "Umar Farooq")
eyebrow(s, "PART 2 · UMAR FAROOQ")
title(s, "Being honest about limits", size=36)
card(s, M, 2.3, 5.6, 4.3, radius=0.08)
text(s, M + 0.3, 2.5, 5.0, 0.5, [[("What it doesn't do (yet)", 16, INK, True, HEAD)]])
bullets1 = ["Only default status/file paths are checked", "No JavaScript execution — runtime-only IDs are missed",
            "Discovered hostnames/IPs are listed but never probed — a hard scope rule",
            "CVE matching is a keyword search: a match is a lead, not proof"]
ty = 3.1
for b in bullets1:
    text(s, M + 0.3, ty, 5.0, 0.6, [[("•  ", 13, PURPLE, True, BODY), (b, 12.5, MUTED, False, BODY)]], line_spacing=1.2)
    ty += 0.78
card(s, 7.0, 2.3, 5.4, 4.3, accent=TEAL, radius=0.08)
text(s, 7.3, 2.5, 4.8, 0.5, [[("What's next", 16, INK, True, HEAD)]])
bullets2 = ["SSH host-key & TLS certificate reuse between onion and clearnet hosts",
            "Optional headless-browser mode for JavaScript-rendered content",
            "Wider authorized testing: bug-bounty / VDP programs, our own deployments"]
ty = 3.1
for b in bullets2:
    text(s, 7.3, ty, 4.8, 0.8, [[("•  ", 13, TEAL, True, BODY), (b, 12.5, MUTED, False, BODY)]], line_spacing=1.2)
    ty += 0.95
footer(s, "OnionLeak · Part 2 Umar Farooq", "9 / 15")

# ------------------------------------------------- 10. CONCLUSION/transition (Umar)
s = add_slide()
presenter_tag(s, "Umar Farooq")
eyebrow(s, "PART 2 · UMAR FAROOQ")
title(s, "A working, tested, v3-native scanner — where the old one no longer works at all.", size=28, w=12, t=1.0)
cards10 = [
    ("Detects", "6 modules, CVSS-scored, CVE-enriched, favicon-correlated", PURPLE, PURPLE_DEEP),
    ("Respects scope", "No crawling, no probing beyond the target, PECA 2016 & NIST SP 800-115 aligned", TEAL, TEAL),
    ("Honest about limits", "Known gaps stated plainly, not hidden — see the previous slide", CORAL, CORAL_DEEP),
]
cx = M
for label, desc, accent, pillfg in cards10:
    w = 3.75
    card(s, cx, 3.0, w, 3.2, accent=accent, radius=0.08)
    pill(s, cx + 0.25, 3.25, w - 0.5, 0.42, label, fg=pillfg, bg=WHITE)
    text(s, cx + 0.25, 3.85, w - 0.5, 2.1, [[(desc, 13, MUTED, False, BODY)]], line_spacing=1.25)
    cx += w + 0.2
footer(s, "OnionLeak · Part 2 Umar Farooq", "10 / 15")

# ------------------------------------------------- 11. FINDINGS (Awad)
s = add_slide(BG2)
presenter_tag(s, "Awad Ahmed")
eyebrow(s, "PART 3 · AWAD AHMED")
title(s, "Real findings, on the live lab", size=36)
picture(s, f"{IMG}/svc1.png", M, 2.25, h=3.75)
text(s, M, 6.18, 4.0, 0.4, [[("svc-apache-leaky", 15, INK, True, HEAD)]])
badge(s, M + 3.1, 6.16, 1.9, 0.4, "100/100 Critical", RED, RGBColor(0xFC, 0xE8, 0xE8))
picture(s, f"{IMG}/svc2.png", 6.9, 2.25, h=3.75)
text(s, 6.9, 6.18, 4.0, 0.4, [[("svc-nginx-leaky", 15, INK, True, HEAD)]])
badge(s, 6.9 + 3.1, 6.16, 1.9, 0.4, "100/100 Critical", RED, RGBColor(0xFC, 0xE8, 0xE8))
footer(s, "OnionLeak · Part 3 Awad Ahmed", "11 / 15")

# ------------------------------------------------- 12. EVALUATION (Awad)
s = add_slide()
presenter_tag(s, "Awad Ahmed")
eyebrow(s, "PART 3 · AWAD AHMED")
title(s, "Measured against ground truth", size=36)
picture(s, f"{IMG}/eval.png", M, 2.3, h=4.5)
passes = [
    "v3 compatibility: 3 of 3 scanned (OnionScan: 0 of 3)",
    "Detection rate: 9 of 9 planted leaks (100%)",
    "0 false positives on the hardened control",
    "Virtual hosts correctly downgraded, not false-flagged",
    "Operator correlation: both leaky services grouped together",
]
ty = 2.3
for p in passes:
    card(s, 7.7, ty, 4.9, 0.78, radius=0.12)
    badge(s, 7.85, ty + 0.19, 1.0, 0.38, "PASS", GREEN, RGBColor(0xE4, 0xF4, 0xE9))
    text(s, 9.0, ty + 0.13, 3.4, 0.55, [[(p, 10.5, INK, False, BODY)]], line_spacing=1.1)
    ty += 0.92
footer(s, "OnionLeak · Part 3 Awad Ahmed", "12 / 15")

# ------------------------------------------------- 13. ENRICHMENT (Awad)
s = add_slide(BG2)
presenter_tag(s, "Awad Ahmed")
eyebrow(s, "PART 3 · AWAD AHMED")
title(s, "Beyond detection: four new capabilities", size=32, w=12)
feats = [
    ("CVE mapping", "Disclosed versions checked live against the NVD. Apache 2.4.58 matched CVE-2023-43622 — a real, current CVE."),
    ("Favicon correlation", "MurmurHash3 favicon fingerprinting — the same convention Shodan and Censys use — in pure Python."),
    ("Generated narrative", "A plain-English summary per service and for the whole scan, built only from real finding data."),
    ("Score trend", "An opt-in, append-only ledger tracks exposure score across repeated scans as a sparkline."),
]
ty = 2.3
for h3, desc in feats:
    card(s, M, ty, 6.4, 1.05, radius=0.1)
    text(s, M + 0.25, ty + 0.12, 6.0, 0.4, [[(h3, 14, INK, True, HEAD)]])
    text(s, M + 0.25, ty + 0.5, 6.0, 0.5, [[(desc, 10.5, MUTED, False, BODY)]], line_spacing=1.15)
    ty += 1.15
picture(s, f"{IMG}/enrich.png", 7.7, 2.3, w=4.9)
footer(s, "OnionLeak · Part 3 Awad Ahmed", "13 / 15")

# ------------------------------------------------- 14. FIX & RESCAN (Awad)
s = add_slide()
presenter_tag(s, "Awad Ahmed")
eyebrow(s, "PART 3 · AWAD AHMED")
title(s, "The full find → fix → retest cycle", size=32, w=12)
picture(s, f"{IMG}/rescan.png", M, 2.3, h=4.5)
rows14 = [("svc-apache-leaky", ".git removed, status page disabled", "100", "35", RED, GREEN),
          ("svc-nginx-leaky", ".env removed, status page disabled", "100", "70", RED, AMBER)]
ty = 2.3
for name, desc, before, after, c1, c2 in rows14:
    card(s, 7.3, ty, 5.1, 1.0, radius=0.12)
    text(s, 7.5, ty + 0.12, 3.0, 0.4, [[(name, 14, INK, True, HEAD)]])
    text(s, 7.5, ty + 0.5, 3.0, 0.4, [[(desc, 10, MUTED, False, BODY)]])
    text(s, 10.6, ty + 0.25, 1.6, 0.5, [[(before, 20, c1, True, HEAD), (" → ", 13, MUTED, False, BODY), (after, 20, c2, True, HEAD)]])
    ty += 1.15
text(s, 7.3, ty + 0.1, 5.1, 1.0,
     [[("The remaining findings — version banner, GPS photo, analytics IDs — were deliberately left "
        "unfixed, and correctly remain.", 11.5, MUTED, False, BODY)]], line_spacing=1.25)
footer(s, "OnionLeak · Part 3 Awad Ahmed", "14 / 15")

# ------------------------------------------------- 15. RESULTS SUMMARY (Awad, final)
s = add_slide(BG2)
presenter_tag(s, "Awad Ahmed")
eyebrow(s, "PART 3 · AWAD AHMED")
title(s, "The numbers, in one slide", size=36)
stats4 = [("10", "true positives", GREEN, RGBColor(0xE4, 0xF4, 0xE9)), ("2", "true negatives", GREEN, RGBColor(0xE4, 0xF4, 0xE9)),
          ("0", "false positives", PURPLE, RGBColor(0xEF, 0xE7, 0xFD)), ("0", "false negatives", PURPLE, RGBColor(0xEF, 0xE7, 0xFD))]
cx = M
w4 = (13.333 - 2 * M - 3 * 0.25) / 4
for val, lbl, fg, bg in stats4:
    card(s, cx, 2.35, w4, 1.7, radius=0.1)
    text(s, cx, 2.5, w4, 0.9, [[(val, 40, fg, True, HEAD)]], align=PP_ALIGN.CENTER)
    text(s, cx, 3.35, w4, 0.5, [[(lbl, 10.5, MUTED, False, MONO)]], align=PP_ALIGN.CENTER)
    cx += w4 + 0.25
stats3 = [("100%", "detection rate (recall)", CORAL), ("3 / 3", "v3 services scanned — OnionScan: 0/3", PURPLE), ("108", "automated tests, all passing", GREEN)]
cx = M
w3 = (13.333 - 2 * M - 2 * 0.3) / 3
for val, lbl, fg in stats3:
    card(s, cx, 4.3, w3, 1.5, radius=0.1)
    text(s, cx, 4.45, w3, 0.7, [[(val, 26, fg, True, HEAD)]], align=PP_ALIGN.CENTER)
    text(s, cx, 5.1, w3, 0.6, [[(lbl, 10, MUTED, False, MONO)]], align=PP_ALIGN.CENTER)
    cx += w3 + 0.3
text(s, M, 6.1, 8.0, 0.6, [[("Thank you — we're happy to take questions.", 17, INK, True, HEAD)]])
text(s, 13.333 - M - 4.0, 6.15, 4.0, 0.5, [[("Rubas Ali · Umar Farooq · Awad Ahmed", 11, MUTED, False, MONO)]], align=PP_ALIGN.RIGHT)
footer(s, "OnionLeak · Part 3 Awad Ahmed", "15 / 15")

out = str(ROOT / "docs/OnionLeak_Slides.pptx")
prs.save(out)
print("wrote", out)
