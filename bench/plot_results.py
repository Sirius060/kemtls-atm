"""
把 results/*.csv 畫成報告用的圖（只需要 matplotlib）。

    python bench/plot_results.py

輸出：results/fig_handshake.png、results/fig_network.png
"""

from __future__ import annotations

import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")

MODES = ["sig", "sig-pdk", "kemtls", "kemtls-pdk"]
LABEL = {"sig": "A  sig", "sig-pdk": "A' sig-pdk", "kemtls": "B  KEMTLS", "kemtls-pdk": "C  KEMTLS-PDK"}
# 簽章類 = 藍色系、KEM 類 = 橘色系；完整版深色圓點實線，PDK 版淺色方塊虛線
COLOR = {"sig": "#08519C", "sig-pdk": "#4A87C2", "kemtls": "#A63603", "kemtls-pdk": "#D9600F"}
MARKER = {"sig": "o", "sig-pdk": "s", "kemtls": "o", "kemtls-pdk": "s"}
DASH = {"sig": "-", "sig-pdk": "--", "kemtls": "-", "kemtls-pdk": "--"}
GREY = "#6B6B6B"


def style():
    plt.rcParams.update({
        "font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9, "legend.fontsize": 8,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.spines.top": False, "axes.spines.right": False,
        "axes.titlelocation": "left", "legend.frameon": False, "savefig.dpi": 400,
        "savefig.bbox": "tight", "xtick.direction": "out", "ytick.direction": "out",
    })


def read(name):
    with open(os.path.join(RES, name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


def letter(ax, s):
    ax.text(-0.02, 1.08, s, transform=ax.transAxes, fontweight="bold", fontsize=10, ha="right", va="bottom")


def fig_handshake():
    rows = {r["mode"]: r for r in read("handshake.csv")}
    fig, (a, b) = plt.subplots(1, 2, figsize=(5.6, 2.4), sharey=True, gridspec_kw={"wspace": 0.12})
    y = list(range(len(MODES)))[::-1]
    for yi, m in zip(y, MODES):
        c2s, s2c = int(rows[m]["bytes_client_to_server"]), int(rows[m]["bytes_server_to_client"])
        a.barh(yi, c2s / 1000, color=COLOR[m], height=0.6)
        a.barh(yi, s2c / 1000, left=c2s / 1000, color=COLOR[m], alpha=0.45, height=0.6, hatch="////",
               edgecolor="white", linewidth=0)
        a.text((c2s + s2c) / 1000 + 0.15, yi, f"{(c2s + s2c) / 1000:.1f} kB", va="center", fontsize=8)
    a.set_yticks(y, [LABEL[m] for m in MODES])
    a.set_xlim(0, 9.5)
    a.set_xlabel("Handshake bytes (kB)")
    a.set_title("KEM authentication shrinks\nthe handshake")
    a.text(0, -0.34, "solid: client→server\nhatched: server→client", transform=a.transAxes,
           ha="left", va="top", fontsize=8, color=GREY)
    letter(a, "a")

    for yi, m in zip(y, MODES):
        for off, side, filled in ((0.13, "server", True), (-0.13, "client", False)):
            med = float(rows[m][f"{side}_cpu_median_us"])
            p95 = float(rows[m][f"{side}_cpu_p95_us"])
            b.plot([med, p95], [yi + off] * 2, color=COLOR[m], lw=1)
            b.plot(med, yi + off, MARKER[m], color=COLOR[m], mfc=COLOR[m] if filled else "white", ms=5)
    b.tick_params(labelleft=False)
    b.set_xlim(0, None)
    b.margins(x=0.05)
    b.set_xlabel("Compute time per handshake (µs)")
    b.set_title("Server compute drops most\nwith KEMTLS-PDK")
    b.text(0, -0.34, "filled: server, open: client\nmarker = median, line to p95",
           transform=b.transAxes, ha="left", va="top", fontsize=8, color=GREY)
    letter(b, "b")
    return fig


def fig_network():
    rows = read("network.csv")
    rtts = sorted({float(r["rtt_ms"]) for r in rows})
    bws = sorted({float(r["bandwidth_mbps"]) for r in rows})
    fig, axes = plt.subplots(1, len(rtts), figsize=(6.3, 2.3), sharey=True, gridspec_kw={"wspace": 0.12})
    for ax, rtt in zip(axes, rtts):
        for m in MODES:
            pts = sorted((float(r["bandwidth_mbps"]), float(r["ttfr_median_ms"]) - 2 * rtt)
                         for r in rows if r["mode"] == m and float(r["rtt_ms"]) == rtt)
            ax.plot([p[0] for p in pts], [p[1] for p in pts], DASH[m], marker=MARKER[m], color=COLOR[m],
                    ms=4, lw=1.2, label=LABEL[m])
        ax.set_xscale("log")
        ax.set_xticks(bws, [f"{b:g}" for b in bws])
        ax.minorticks_off()
        ax.set_title(f"RTT {rtt:g} ms", fontsize=8)
        ax.margins(0.06)
    axes[0].set_ylabel("Time to first reply\nminus 2×RTT (ms)")
    fig.supxlabel("Link bandwidth (Mbps, log scale)", fontsize=9, y=-0.04)
    fig.suptitle("Smaller handshakes save time on slow links; at 100 Mbps the modes tie",
                 x=0.125, ha="left", fontsize=9, y=1.08)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=4, handlelength=2.2)
    return fig


def main():
    style()
    for name, make in (("fig_handshake.png", fig_handshake), ("fig_network.png", fig_network)):
        fig = make()
        fig.savefig(os.path.join(RES, name))
        plt.close(fig)
        print("saved", os.path.join("results", name))


if __name__ == "__main__":
    main()
