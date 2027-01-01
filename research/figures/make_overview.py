import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

out = sys.argv[1]
INK = "#1f2328"; MUTED = "#57606a"; LINE = "#d0d7de"
GOOD = "#1a7f37"; BAD = "#cf222e"; WARN = "#9a6700"; NA = "#8c959f"
NEWBG = "#dafbe1"; BROKEBG = "#ffebe9"
plt.rcParams["font.family"] = "DejaVu Sans"

fig = plt.figure(figsize=(16, 13.4), dpi=150)
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 160); ax.set_ylim(0, 134); ax.axis("off")

# ---------- title + the problem ----------
ax.text(4, 130, "Post-quantum rotatable password storage: what exists, what was flawed, what we built",
        fontsize=19, weight="bold", color=INK, va="top")
ax.text(4, 125.2, "How websites store passwords:   password  →  Argon2id hash  →  locked with a secret company key  →  database",
        fontsize=12.5, color=INK, va="top")
ax.text(4, 121.4, "The goal:  change (rotate) that company key regularly, without users' passwords, without exposing the hashes, "
        "safe against\nfuture quantum computers, and without letting a malicious database insider cheat.",
        fontsize=12.5, color=INK, va="top", linespacing=1.4)

# ---------- comparison table ----------
cols = ["Can rotate key\nwithout password\nresets", "Rotation never\nexposes the\nhashes", "One tiny update\nfor all users",
        "Quantum-safe", "Safe against a\ntampering\ninsider", "Storage\nper user"]
rows = [
    ("Plain HMAC pepper", "what most sites do", ["no", "na", "na", "yes", "yes", "32 B"], None),
    ("AES pepper in HSM", "Dropbox, 2016", ["yes", "no", "no", "yes", "yes", "70 B"], None),
    ("Nested encryption", "Boyd et al., 2020", ["yes", "yes", "no", "yes", "yes", "6.5 KB"], None),
    ("Classic updatable encryption", "RISE, SHINE, … (2017–20)", ["yes", "yes", "yes", "no", "some", "small"], None),
    ("Isogeny updatable encryption", "COM-UE 2024, DINE 2025", ["yes", "yes", "yes", "new", "yes", "0.5–22 KB"], None),
    ("Lattice updatable encryption", "LWEUE, Jiang 2020", ["yes", "yes", "yes", "yes", "BROKEN", "1 MB"], "broken"),
    ("EpochSlots", "NEW, built here", ["yes", "yes*", "yes", "yes", "yes", "14 KB"], "new"),
    ("ModuleRCV (recompute check)", "NEW, built here", ["yes", "yes", "yes", "yes", "yes", "4.6 KB"], "new"),
]
x0, name_w, col_w = 4, 46, 18.3
top = 111; head_h = 9.5; row_h = 6.6
for i, c in enumerate(cols):
    ax.text(x0 + name_w + col_w * (i + .5), top - head_h / 2, c, ha="center", va="center", fontsize=10.5,
            weight="bold", color=INK, linespacing=1.15)
ax.text(x0 + 1, top - head_h / 2, "Approach", va="center", fontsize=11, weight="bold", color=INK)
ax.plot([x0, x0 + name_w + col_w * 6], [top - head_h] * 2, color=INK, lw=1.2)

sym = {"yes": ("✓", GOOD), "yes*": ("✓*", GOOD), "no": ("✗", BAD), "na": ("—", NA), "some": ("some", WARN), "new": ("⚠ new,\nunproven maths", WARN), "BROKEN": ("✗ BROKEN\nby our attack", BAD)}
for r, (name, sub, cells, tag) in enumerate(rows):
    y = top - head_h - row_h * (r + 1)
    if tag:
        ax.add_patch(Rectangle((x0, y), name_w + col_w * 6, row_h, color=NEWBG if tag == "new" else BROKEBG, lw=0, zorder=0))
    ax.text(x0 + 1, y + row_h * .63, name, fontsize=12, weight="bold", color=INK, va="center")
    ax.text(x0 + 1, y + row_h * .27, sub, fontsize=9.8, color=GOOD if tag == "new" else MUTED, va="center",
            weight="bold" if tag == "new" else "normal")
    for i, v in enumerate(cells):
        cx = x0 + name_w + col_w * (i + .5)
        if i == 5:
            color = BAD if v == "1 MB" else INK
            ax.text(cx, y + row_h / 2, v, ha="center", va="center", fontsize=12, color=color,
                    weight="bold" if v == "1 MB" else "normal")
        else:
            s, colr = sym[v]
            fs = 10 if v in ("BROKEN", "new") else (12 if v == "some" else 17)
            ax.text(cx, y + row_h / 2, s, ha="center", va="center", fontsize=fs, color=colr, weight="bold", linespacing=1.05)
    ax.plot([x0, x0 + name_w + col_w * 6], [y, y], color=LINE, lw=.8)

ty = top - head_h - row_h * len(rows) - 2.6
ax.text(x0, ty, "Before this work, nothing ticked all five using well-studied post-quantum maths. "
        "Isogeny schemes come close but rest on new assumptions\n(and are slow, ~3.5 s, or fit only 28-byte secrets). "
        "The lattice scheme (LWEUE) looked like the answer, and it is the one we broke.", fontsize=11, color=INK, va="top", weight="bold")
ax.text(x0, ty - 6.6, "* EpochSlots: every user's record must be refreshed by the key holder at least once per 12 rotations, "
        "and that refresh does see the hash.   Classic schemes: only some have tamper protection.   LWEUE: 1 MB per user.",
        fontsize=9.8, color=MUTED, va="top")

# ---------- what we built ----------
by = 30
ax.text(4, by + 4.5, "What we built", fontsize=16, weight="bold", color=INK)
cards = [
    ("1. The attack", BAD,
     "A database insider tampers with\ntheir own record and watches\nlogins succeed or fail. From those\n"
     "yes/no answers alone they recover\nthe exact company key, then crack\neveryone's passwords.\n\n"
     "Full size: ~30,700 logins, ~3 min."),
    ("2. EpochSlots", GOOD,
     "The practical fix. Built only from\nNIST-standard parts (ML-KEM-768,\nAES-GCM).\n\n"
     "One 8-byte update rotates every\nuser. Every tampering attempt\nrejected. 14 KB per user.\nRuns on an ordinary VPS."),
    ("3. ModuleRCV", GOOD,
     "Repairs the broken lattice scheme\nwith a \"recompute and compare\"\ncheck, so tampering teaches the\n"
     "attacker nothing. Module-LWE:\n4.6 KB per user, one-way updates,\nrekey without passwords.\n"
     "Served by the rotapass\nHTTP service (any language)."),
    ("4. Groundwork", "#0969da",
     "• Security model: what \"secure\"\n   means here, and why rollback\n   needs key-holder state\n"
     "• Literature map (what is solved)\n• OnionPHE: rate limiter with a\n   post-quantum oblivious PRF\n"
     "• Python packages rpv + rotapass:\n   7 schemes, 265 tests, benchmarks"),
]
cw, gap = 36.5, 2.5
for i, (title, colr, body) in enumerate(cards):
    cx = 4 + i * (cw + gap)
    ax.add_patch(FancyBboxPatch((cx, 3), cw, by - 1, boxstyle="round,pad=0,rounding_size=1.2",
                                fc="white", ec=colr, lw=2))
    ax.add_patch(Rectangle((cx + .3, by - 4.6), cw - .6, 5.2, color=colr, lw=0))
    ax.text(cx + 1.6, by - 2, title, fontsize=13.5, weight="bold", color="white", va="center")
    ax.text(cx + 1.6, by - 7, body, fontsize=10.6, color=INK, va="top", linespacing=1.38)

fig.savefig(out, facecolor="white")
print("saved", out)
