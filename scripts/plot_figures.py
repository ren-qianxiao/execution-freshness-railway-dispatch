"""Reproduce Figures 5, 6, and 7 from archived simulation outputs in ../results/."""
import csv
import json
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import PercentFormatter

from artifact_paths import ARCHIVE, output_parser, prepare_output

INK = "#1B1F23"
RED = "#C0392B"
BLUE = "#1F77B4"
CYAN = "#0E8A9D"
PURPLE = "#6A3D9A"
GREEN = "#1B9E77"
GOLD = "#B87300"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Arial"],
    "font.size": 9.0,
    "axes.edgecolor": INK,
    "axes.linewidth": 0.9,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "xtick.color": INK,
    "ytick.color": INK,
    "text.color": INK,
    "mathtext.fontset": "dejavusans",
})

NAMES = {"F": "This work", "PULL": "PULL", "PUSH": "PUSH", "SLC": "SLC", "EVOKE": "EVOKE-proxy", "LEASE": "LEASE"}
COLORS = dict(zip(NAMES, (RED, BLUE, CYAN, PURPLE, GREEN, GOLD)))
MARKS = dict(zip(NAMES, ("o", "s", "^", "v", "P", "D")))
LINES = dict(zip(NAMES, ("-", "--", ":", "-.", "--", ":")))
LEASES = (5.0, 15.0, 29.5, 60.0, 120.0)
PROFILES = ("off5", "off30", "off120")


def data_rows(path: Path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return {(r["profile"], float(r["L"]), r["scheme"]): r for r in csv.DictReader(stream)}


def panel(ax, title: str):
    ax.set_title(title, loc="left", fontweight="bold", fontsize=10.5, pad=6)
    ax.grid(color="#E4E4E4", linewidth=0.65)
    ax.set_axisbelow(True)


def legend_handles():
    handles = []
    for k in NAMES:
        mfc = "none" if k == "PULL" else COLORS[k]
        ms = 5.6 if k == "PULL" else (5.0 if k == "F" else 4.6)
        handles.append(
            Line2D([0], [0], label=NAMES[k], color=COLORS[k], ls=LINES[k],
                   marker=MARKS[k], markerfacecolor=mfc, markeredgewidth=1.3, lw=1.6, ms=ms)
        )
    return handles


def build_fig5(rows, output, dpi):
    fig, axs = plt.subplots(1, 2, figsize=(10.5, 4.4))
    fig.subplots_adjust(left=0.075, right=0.985, top=0.77, bottom=0.14, wspace=0.20)
    x_idx = np.arange(len(LEASES))

    for ax, field, ci, title in zip(
        axs,
        ["availability", "beyond_bound"],
        ["availability_ci", "beyond_ci"],
        ["(a) Availability vs. lease length", "(b) Beyond-bound authorisation vs. lease length"],
    ):
        for k in NAMES:
            data = [rows["off30", L, k] for L in LEASES]
            mfc = "none" if k == "PULL" else COLORS[k]
            ms = 6.2 if k == "PULL" else (5.2 if k == "F" else 4.5)
            lw = 2.0 if k == "F" else 1.4
            zo = 7 if k == "F" else (4 if k == "EVOKE" else (3 if k == "PULL" else 2))
            ax.errorbar(
                x_idx,
                [float(r[field]) for r in data],
                yerr=[float(r[ci]) for r in data],
                color=COLORS[k], linestyle=LINES[k], marker=MARKS[k],
                markerfacecolor=mfc, markeredgewidth=1.2,
                lw=lw, ms=ms, capsize=2.3, zorder=zo,
            )
        ax.axvline(2, color=INK, alpha=0.55, ls=":", lw=1.3, zorder=1)
        ax.set_xticks(x_idx)
        ax.set_xticklabels([f"{L:g}" for L in LEASES])
        ax.set_xlabel("Configured lease $L$ (min)")
        panel(ax, title)

    axs[0].plot(
        x_idx,
        [float(rows["off30", L, "F"]["analytic_avail"]) for L in LEASES],
        color=INK, linestyle=(0, (5, 3)), lw=1.3, zorder=6,
    )
    axs[0].yaxis.set_major_formatter(PercentFormatter(1))
    axs[0].set_ylim(0, 1.07)
    axs[0].set_ylabel("Mean availability")
    axs[1].set_ylabel("Beyond-bound authorisations per 1,000")
    axs[1].set_ylim(-1.1, 28.0)

    all_handles = legend_handles() + [
        Line2D([0], [0], color=INK, ls=(0, (5, 3)), lw=1.3, label="Analytical envelope (Eq. (2))")
    ]
    fig.legend(handles=all_handles, loc="upper center", bbox_to_anchor=(0.5, 0.985),
               ncol=4, fontsize=8.5, frameon=False, columnspacing=1.5, handlelength=2.4)
    fig.savefig(output / "Figure_5.png", dpi=dpi, facecolor="white")
    plt.close(fig)


def build_fig6(rows, output, dpi):
    fig, axs = plt.subplots(1, 3, figsize=(10.8, 4.35), sharex=True, sharey=True)
    fig.subplots_adjust(left=0.075, right=0.985, top=0.90, bottom=0.24, wspace=0.14)

    for ax, profile in zip(axs, PROFILES):
        panel(ax, f"{profile[3:]} min median outage")
        for k in NAMES:
            data = [rows[profile, L, k] for L in LEASES]
            x = [float(d["availability"]) for d in data]
            y = [float(d["beyond_bound"]) for d in data]
            ax.plot(x, y, lw=1.25 if k != "F" else 1.8, color=COLORS[k], ls=LINES[k],
                    zorder=6 if k == "F" else 2)
            for i, (xv, yv) in enumerate(zip(x, y)):
                feasible = LEASES[i] <= 29.5
                ms = 6.2 if k == "PULL" else (5.4 if k == "F" else 4.6)
                mfc = COLORS[k] if feasible else "white"
                if k == "PULL":
                    mfc = "#D8E8F5" if feasible else "white"
                zo = 7 if k == "F" else (5 if k == "PUSH" else (4 if k == "EVOKE" else 3))
                ax.plot(xv, yv, linestyle="none", marker=MARKS[k], ms=ms,
                        color=COLORS[k], mfc=mfc, markeredgewidth=1.15, zorder=zo)
        ax.xaxis.set_major_formatter(PercentFormatter(1))
        ax.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
        ax.set_xticklabels(["0%", "20%", "40%", "60%", "80%", "100%"], fontsize=8.0)
        ax.set_yscale("symlog", linthresh=0.03)
        ax.set_yticks([0, 0.03, 0.1, 1, 10, 30])
        ax.set_yticklabels(["0", "0.03", "0.1", "1", "10", "30"])
        ax.set(xlim=(-0.02, 1.06), ylim=(-0.012, 48))
        ax.set_xlabel("Availability")

    axs[0].set_ylabel("Beyond-bound authorisations per 1,000")
    fig.legend(handles=legend_handles(), loc="lower center", bbox_to_anchor=(0.5, 0.075),
               ncol=6, fontsize=8.6, frameon=False, columnspacing=1.3)
    fig.text(0.5, 0.032,
             "Filled markers: feasible leases (L ≤ 29.5 min).   Open markers: leases above feasibility ceiling (L > 29.5 min).",
             ha="center", fontsize=8.4, color="#333333")
    fig.savefig(output / "Figure_6.png", dpi=dpi, facecolor="white")
    plt.close(fig)


def build_fig7(path: Path, output, dpi):
    extra = json.loads(path.read_text(encoding="utf-8-sig"))
    grid = extra["feasibility_boundary_grid"]
    x = sorted({r["m_off"] for r in grid})
    y = sorted({r["l_max"] for r in grid})
    lookup = {(r["m_off"], r["l_max"]): r["sim_avail"] for r in grid}
    z = np.array([[lookup[(u, v)] for u in x] for v in y])
    data = sorted(
        (r for r in extra["mediation_variables"] if r["profile"] == "off30" and not r["queued_delivery"]),
        key=lambda r: r["L"],
    )

    fig, (ax, bx) = plt.subplots(1, 2, figsize=(10.5, 4.3), gridspec_kw={"width_ratios": [1.02, 1.1]})
    fig.subplots_adjust(left=0.065, right=0.935, top=0.90, bottom=0.14, wspace=0.28)

    panel(ax, "(a) Feasibility boundary and availability")
    im = ax.contourf(x, y, z, levels=np.linspace(0.3, 1.0, 15), cmap="YlGnBu", extend="both")
    lines = ax.contour(x, y, z, levels=[0.75, 0.85], colors=[INK, "white"], linewidths=1.5)
    ax.clabel(lines, fmt={0.75: "75%", 0.85: "85%"}, fontsize=8.5, inline=True, manual=[(42, 48), (22, 40)])
    ax.scatter([r["m_off"] for r in grid], [r["l_max"] for r in grid], s=5, c=INK, alpha=0.35)
    ax.set(xlabel="Median outage $m_{\\mathrm{off}}$ (min)", ylabel="Maximum physical exposure $L_{\\max}$ (min)")
    fig.colorbar(im, ax=ax, label="Mean availability", shrink=0.88, format=PercentFormatter(1))

    panel(bx, "(b) Offline attachment age and refusal rates")
    tick = np.arange(len(data))
    bx.plot(tick, [r["fp_stale_blocked_per_1k"] for r in data], "o--", color=BLUE, lw=1.6, ms=5, label="False-expiry refusals")
    bx.plot(tick, [r["tp_stale_blocked_per_1k"] for r in data], "s:", color=GREEN, lw=1.6, ms=5, label="True stale blocks")
    bx.set(xticks=tick, xticklabels=[f'{r["L"]:g}' for r in data],
           xlabel="Configured lease $L$ (min)", ylabel="Refusals per 1,000", ylim=(0, 485))
    rx = bx.twinx()
    rx.spines["right"].set_visible(True)
    rx.set(ylabel="Mean attachment age (min)", ylim=(0, 60))
    rx.plot(tick, [r["mean_auth_age_off_min"] for r in data], "^-", color=RED, lw=1.7, ms=5.5, label="Mean attachment age")
    pairs = bx.get_legend_handles_labels(), rx.get_legend_handles_labels()
    bx.legend(pairs[0][0] + pairs[1][0], pairs[0][1] + pairs[1][1],
              loc="upper center", bbox_to_anchor=(0.48, 0.99), fontsize=8.0, frameon=True,
              facecolor="white", framealpha=0.9, edgecolor="#DDDDDD")
    fig.savefig(output / "Figure_7.png", dpi=dpi, facecolor="white")
    plt.close(fig)


def main():
    parser = output_parser("Draw manuscript Figs. 5–7.", "figures")
    parser.add_argument("--data-dir", type=Path, default=ARCHIVE, help="simulation inputs (default: results)")
    parser.add_argument("--dpi", type=int, default=1000, help="PNG resolution (default: 1000)")
    args = parser.parse_args()
    if args.dpi <= 0:
        parser.error("--dpi must be positive")
    output = prepare_output(args.out_dir, parser)
    rows = data_rows(args.data_dir / "results.csv")
    build_fig5(rows, output, args.dpi)
    build_fig6(rows, output, args.dpi)
    build_fig7(args.data_dir / "extra_results.json", output, args.dpi)
    print(f"Generated Figure_5.png, Figure_6.png, and Figure_7.png in {output}")


if __name__ == "__main__":
    main()
