#!/usr/bin/env python3
"""Charts for the Linux vs Windows comparison (counts only; no marker text anywhere)."""

import csv, glob, os
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

R = os.path.expanduser("~/ccf-vol/results")
OUT = os.path.join(R, "charts")
LINUX, WIN = "#257de0", "#f47230"  # categorical slots 1 and 2 (reference palette, light)
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
STAGES = ["D1", "D2", "D3", "D4"]
STAGE_LABELS = [
    "D1\nlive, mid-task",
    "D2\npurged,\nClaude still open",
    "D3\n1 min after exit",
    "D4\n+15 min of\nnormal use",
]
plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 12,
        "text.color": INK,
        "axes.labelcolor": INK2,
        "xtick.color": INK2,
        "ytick.color": INK2,
        "axes.edgecolor": GRID,
    }
)


def gt(run, stage):
    t = {}
    with open(f"{R}/groundtruth/{run}-{stage}.tsv") as f:
        for lab, _enc, _ctx, n in csv.reader(f, delimiter="\t"):
            if lab in ("M1", "M2", "M3"):
                t[lab] = t.get(lab, 0) + int(n)
    return t


def style(ax, title, subtitle):
    ax.set_title(title, loc="left", fontsize=17, fontweight="bold", color=INK, pad=34)
    ax.text(0, 1.035, subtitle, transform=ax.transAxes, fontsize=11.5, color=INK2, va="bottom")
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.yaxis.grid(True, color=GRID, lw=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def rounded_bars(ax, xs, hs, w, color):
    for x, h in zip(xs, hs):
        ax.add_patch(
            FancyBboxPatch(
                (x - w / 2, 0),
                w,
                h,
                boxstyle="round,pad=0,rounding_size=0.04",
                mutation_aspect=max(1, ax.get_ylim()[1]) / 9,
                fc=color,
                ec="white",
                lw=2,
            )
        )


def legend(ax):
    from matplotlib.patches import Patch

    ax.legend(
        handles=[
            Patch(fc=LINUX, label="Linux (Ubuntu, PALL run)"),
            Patch(fc=WIN, label="Windows 11 (WALL run)"),
        ],
        loc="upper right",
        frameon=False,
        fontsize=11.5,
    )


# --- 1. what is physically left in RAM (ground truth, independent of Volatility) ---
lin = [sum(gt("PALL", s).values()) for s in STAGES]
win = [sum(gt("WALL", s).values()) for s in STAGES]
fig, ax = plt.subplots(figsize=(12, 6.75), dpi=160)
x = range(len(STAGES))
w = 0.36
ax.set_ylim(0, max(lin + win) * 1.15)
ax.set_xlim(-0.6, 3.6)
rounded_bars(ax, [i - w / 2 - 0.01 for i in x], lin, w, LINUX)
rounded_bars(ax, [i + w / 2 + 0.01 for i in x], win, w, WIN)
for i in x:
    ax.text(i - w / 2 - 0.01, lin[i] + 12, f"{lin[i]}", ha="center", va="bottom", fontsize=12, color=INK)
    ax.text(i + w / 2 + 0.01, win[i] + 12, f"{win[i]}", ha="center", va="bottom", fontsize=12, color=INK)
ax.set_xticks(list(x))
ax.set_xticklabels(STAGE_LABELS, fontsize=11.5)
ax.set_ylabel("copies of the 3 planted markers in RAM")
style(
    ax,
    "After `claude purge --all`: what is still in RAM",
    "Byte-level count of the question, file and command markers in each 4 GiB image (no Volatility, no plugin)",
)
legend(ax)
ax.annotate(
    "Windows wipes the exited process's\nmemory: -93% within 1 minute",
    xy=(2 + w / 2 + 0.01, win[2] + 75),
    xytext=(2.2, 520),
    fontsize=11,
    color=INK,
    ha="left",
    arrowprops=dict(arrowstyle="-", color=INK2, lw=1),
)
ax.annotate(
    "Linux keeps it after exit;\nlater use overwrites it",
    xy=(3 - w / 2 - 0.01, lin[3] + 75),
    xytext=(2.78, 250),
    fontsize=11,
    color=INK,
    ha="left",
    arrowprops=dict(arrowstyle="-", color=INK2, lw=1),
)
fig.tight_layout()
[
    fig.savefig(f"{OUT}/1-ram-ground-truth.{ext}", dpi=300 if ext == "png" else None)
    for ext in ("png", "svg", "pdf")
]
plt.close(fig)

# --- 2. why: zero pages (Windows zeroes freed pages, Linux does not) ---
zp = {}
with open(f"{R}/charts/zeropages.tsv") as f:
    for name, n, *_ in csv.reader(f, delimiter="\t"):
        zp[name.split(".")[0]] = int(n) * 4096 / 2**20
zl = [zp[f"PALL-{s}"] for s in STAGES]
zw = [zp[f"WALL-{s}"] for s in STAGES]
fig, ax = plt.subplots(figsize=(12, 6.75), dpi=160)
ax.plot(list(x), zl, color=LINUX, lw=2.5, marker="o", ms=9, mec="white", mew=2, label="Linux")
ax.plot(list(x), zw, color=WIN, lw=2.5, marker="o", ms=9, mec="white", mew=2, label="Windows 11")
ax.set_ylim(0, 800)
ax.set_xlim(-0.4, 3.4)
for i in x:
    ax.text(i, zl[i] + 22, f"{zl[i]:.0f}", ha="center", fontsize=11.5, color=INK)
    ax.text(i, zw[i] - 50, f"{zw[i]:.0f}", ha="center", fontsize=11.5, color=INK)
ax.annotate(
    "+181 MiB of zeroed pages right after exit\n(Claude had 390 MiB private memory at D2)",
    xy=(2, zw[2]),
    xytext=(2.2, 470),
    fontsize=11,
    arrowprops=dict(arrowstyle="-", color=INK2, lw=1),
)
ax.set_xticks(list(x))
ax.set_xticklabels(STAGE_LABELS, fontsize=11.5)
ax.set_ylabel("all-zero 4 KiB pages in the image (MiB)")
style(
    ax,
    "Why Windows loses it: the zero-page thread",
    "Linux leaves freed pages as they are; Windows overwrites a dead process's pages with zeros",
)
ax.legend(loc="center left", frameon=False, fontsize=11.5, bbox_to_anchor=(0, 0.62))
fig.tight_layout()
[fig.savefig(f"{OUT}/2-zero-pages.{ext}", dpi=300 if ext == "png" else None) for ext in ("png", "svg", "pdf")]
plt.close(fig)
print("ok", lin, win)

# --- 3. what the plugins recover, next to what is physically in RAM ---
score_path = f"{R}/v3/score.tsv"
if os.path.exists(score_path):
    sc = {}
    with open(score_path) as f:
        for r in csv.DictReader(f, delimiter="\t"):
            sc[(r["os"], r["stage"])] = r
    rowsdef = [
        ("Typed question,\nwith typing time", "question_typed", "M1"),
        ("Content of the file\nClaude wrote", "file_content", "M2"),
        ("Bash command\nClaude ran", "command", "M3"),
        ("Complete transcript\nrecords", "records_complete", None),
        ("Purge tombstones\n(Files)", "tombstones", None),
    ]
    fig, axes = plt.subplots(1, 2, figsize=(13, 6.75), dpi=160, sharey=True)
    for ax, (osname, run, color) in zip(axes, (("Linux", "PALL", LINUX), ("Windows", "WALL", WIN))):
        ax.set_xlim(-0.6, 3.6)
        ax.set_ylim(-0.7, len(rowsdef) - 0.3)
        for yi, (label, key, mk) in enumerate(rowsdef):
            y = len(rowsdef) - 1 - yi
            for xi, st in enumerate(STAGES):
                r = sc.get((osname, st))
                if r is None:
                    continue
                v = int(r[key])
                if mk:  # yes/no + copies in RAM
                    ax.scatter(
                        xi,
                        y + 0.08,
                        s=420,
                        color=color if v else "white",
                        edgecolors=color if v else "#b3b3b3",
                        linewidths=2,
                        zorder=3,
                    )
                    ax.text(
                        xi,
                        y + 0.08,
                        "✓" if v else "",
                        ha="center",
                        va="center",
                        color="white",
                        fontsize=13,
                        fontweight="bold",
                        zorder=4,
                    )
                    ax.text(
                        xi,
                        y - 0.32,
                        f"{gt(run, st).get(mk, 0)} in RAM",
                        ha="center",
                        va="center",
                        fontsize=9.5,
                        color=INK2,
                    )
                else:
                    ax.scatter(
                        xi,
                        y + 0.08,
                        s=420,
                        color=color if v else "white",
                        edgecolors=color if v else "#b3b3b3",
                        linewidths=2,
                        zorder=3,
                    )
                    ax.text(
                        xi,
                        y + 0.08,
                        str(v) if v else "",
                        ha="center",
                        va="center",
                        color="white",
                        fontsize=10.5,
                        fontweight="bold",
                        zorder=4,
                    )
                    if not v:
                        ax.text(
                            xi,
                            y + 0.08,
                            "0",
                            ha="center",
                            va="center",
                            color="#999999",
                            fontsize=10.5,
                            zorder=4,
                        )
        ax.set_xticks(range(4))
        ax.set_xticklabels(["D1\nlive", "D2\npurged,\nopen", "D3\nexited", "D4\n+15 min"], fontsize=11)
        ax.set_title(osname, fontsize=15, fontweight="bold", color=INK, loc="left")
        for s_ in ("top", "right", "left", "bottom"):
            ax.spines[s_].set_visible(False)
        ax.tick_params(length=0)
    axes[0].set_yticks([len(rowsdef) - 1 - i for i in range(len(rowsdef))])
    axes[0].set_yticklabels([r[0] for r in rowsdef], fontsize=11.5, color=INK)
    fig.suptitle(
        "What the claudecode plugins recover after `claude purge --all`",
        x=0.02,
        ha="left",
        fontsize=17,
        fontweight="bold",
        color=INK,
        y=0.985,
    )
    fig.text(
        0.02,
        0.93,
        "Filled = recovered by the plugins (v3). Grey number = copies of that marker physically left in RAM "
        "(byte count, no Volatility).\nControl string: 0 false hits everywhere. The 2 tombstones at D1 are from an earlier purge, before this session.",
        fontsize=10.5,
        color=INK2,
        va="top",
    )
    fig.tight_layout(rect=(0, 0, 1, 0.89))
    [
        fig.savefig(f"{OUT}/3-plugin-recovery.{ext}", dpi=300 if ext == "png" else None)
        for ext in ("png", "svg", "pdf")
    ]
    plt.close(fig)
    print("chart 3 ok")
