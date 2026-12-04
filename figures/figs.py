#!/usr/bin/env python3
"""
Generate 300 DPI publication-grade figures for:
"The Hash-and-Revoke Trap: Signature Malleability in Hash-Keyed Blockchain Revocation Registries for JSON Web Tokens, and a Canonical Signing-Input Fingerprint"

Generates:
  - fig1.png: Base64Url padding quantization (ES256 bit layout) & |E| across all 6 algorithms
  - fig2.png: The Hash-and-Revoke Trap attack lifecycle
  - fig3.png: Naive full-token hashing H(T) vs. canonical fingerprinting H(M) & EVM gas parity

Usage: python figures/figs.py [output_dir]
"""

import os
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.9,
})


def _box(ax, x, y, w, h, text, fc="#F8FAFC", ec="#334155", tc="#0F172A",
         fs=9.5, fw="normal", lw=1.2, rad=0.02):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.008,rounding_size={rad}",
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3
    )
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fs, fontweight=fw, color=tc, zorder=4)


def _arrow(ax, x1, y1, x2, y2, label="", color="#334155", lx_off=0, ly_off=0.02, fs=8.5):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color=color, lw=1.4, shrinkA=2, shrinkB=2),
        zorder=2
    )
    if label:
        ax.text((x1 + x2) / 2 + lx_off, (y1 + y2) / 2 + ly_off, label,
                ha="center", va="center", fontsize=fs, color=color,
                bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=0.85),
                zorder=5)


def make_fig1(out_dir):
    """Base64Url Padding Quantization and Equivalence Class Cardinality |E| across all 6 tested formats."""
    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(10.2, 6.3), gridspec_kw={"height_ratios": [1.12, 1.05]}
    )
    fig.patch.set_facecolor("white")

    # Top panel: Bit-level layout of final Base64Url character for 64-byte (512-bit) signatures
    ax1.set_xlim(0, 10)
    ax1.set_ylim(0, 3.25)
    ax1.axis("off")
    ax1.set_title(
        "Base64Url Padding Quantization & Malleable Equivalence Class Size |E|",
        fontsize=11.5, fontweight="bold", color="#0F172A", pad=10
    )

    _box(ax1, 0.3, 1.72, 5.2, 0.85,
         "First 85 Base64Url Characters\n85 x 6 = 510 signature bits",
         fc="#E0F2FE", ec="#0284C7", fw="bold", fs=9.5)

    bit_w = 0.58
    start_x = 5.85
    for i in range(6):
        is_data = i < 2
        fc = "#DCFCE7" if is_data else "#FEE2E2"
        ec = "#16A34A" if is_data else "#DC2626"
        lbl = f"b{510+i}" if is_data else f"p{i-2}"
        sub = "data" if is_data else "pad"
        _box(ax1, start_x + i * (bit_w + 0.05), 1.72, bit_w, 0.85,
             f"{lbl}\n({sub})", fc=fc, ec=ec, fs=8.5, fw="bold")

    ax1.text(start_x + 3 * bit_w, 2.84,
             "86th Base64Url Character (6 bits = 2 data + P=4 unused padding bits)",
             ha="center", va="center", fontsize=9.5, fontweight="bold", color="#1E293B")
    ax1.text(start_x + 3.05 * (bit_w + 0.05), 1.18,
             "2^4 = 16 distinct encodings decode to the same 64-byte signature (Ed25519 & ES256).\n"
             "Including ECDSA (r, \u2113 - s) algebraic malleability yields |E| = 2 x 16 = 32 valid ES256 tokens.",
             ha="center", va="center", fontsize=8.8, color="#991B1B",
             bbox=dict(boxstyle="round,pad=0.35", fc="#FEF2F2", ec="#FCA5A5"))

    # Bottom panel: Padding bits P and equivalence class size across all 6 algorithms (Table II)
    algs = ["RS256-2048\n(256 B)", "RS256-3072\n(384 B)", "RS256-4096\n(512 B)", "ES256\n(64 B)", "Ed25519\n(64 B)", "HS256\n(32 B)"]
    pad_bits = [4, 0, 2, 4, 4, 2]
    b64_variants = [2 ** p for p in pad_bits]
    total_classes = [16, 1, 4, 32, 16, 4]

    x = range(len(algs))
    bars1 = ax2.bar([i - 0.18 for i in x], b64_variants, width=0.34,
                    label="Base64Url Padding Variants (2^P)", color="#3B82F6", edgecolor="#1D4ED8")
    bars2 = ax2.bar([i + 0.18 for i in x], total_classes, width=0.34,
                    label="Total Malleable Equivalence Class |E|", color="#EF4444", edgecolor="#B91C1C")

    for b in bars1:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.7,
                 f"{int(b.get_height())}", ha="center", va="bottom", fontsize=8.5, color="#1E3A8A")
    for b in bars2:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.7,
                 f"{int(b.get_height())}", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color="#7F1D1D")

    ax2.set_xticks(list(x))
    ax2.set_xticklabels(algs, fontsize=9)
    ax2.set_ylabel("Distinct Valid Token Strings", fontsize=9.5)
    ax2.set_ylim(0, 38)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.legend(loc="upper left", frameon=True, fontsize=8.5)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    plt.tight_layout(pad=1.5)
    plt.savefig(os.path.join(out_dir, "fig1.png"), dpi=300)
    plt.close(fig)


def make_fig2(out_dir):
    """The Hash-and-Revoke Trap Attack Lifecycle."""
    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    fig.patch.set_facecolor("white")
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 5.4)
    ax.axis("off")

    ax.text(5.25, 5.05, "The Hash-and-Revoke Trap Attack Lifecycle",
            ha="center", va="center", fontsize=12, fontweight="bold", color="#0F172A")

    _box(ax, 0.4, 3.3, 2.2, 1.1,
         "1. Token Issued\nT = M . sig\n(Valid JWT)",
         fc="#EFF6FF", ec="#2563EB", fw="bold")

    _box(ax, 3.8, 3.3, 2.8, 1.1,
         "2. On-Chain Revocation\nRegistry stores H(T)\n(Naive Full-Token Hash)",
         fc="#FEF3C7", ec="#D97706", fw="bold")

    _box(ax, 0.4, 0.8, 2.7, 1.25,
         "3. Attacker Mutates T -> T'\nFlip trailing pad bits or (r, \u2113-s)\nNo private key required",
         fc="#FEE2E2", ec="#DC2626", fw="bold")

    _box(ax, 4.0, 0.8, 2.6, 1.25,
         "4. Registry Check\nH(T') != H(T)\nReturns: NOT REVOKED",
         fc="#FEE2E2", ec="#DC2626", fw="bold")

    _box(ax, 7.5, 0.8, 2.6, 1.25,
         "5. Verifier Accepts T'\nLenient decoders accept T'\n100% Revocation Bypass",
         fc="#7F1D1D", ec="#450A0A", tc="white", fw="bold")

    _arrow(ax, 2.65, 3.85, 3.75, 3.85, "Revoke")
    _arrow(ax, 1.5, 3.25, 1.5, 2.12, "Intercept T", lx_off=0.75, ly_off=0.0)
    _arrow(ax, 3.15, 1.42, 3.95, 1.42, "Present T'")
    _arrow(ax, 6.65, 1.42, 7.45, 1.42, "Verify Sig")
    _arrow(ax, 5.2, 3.25, 5.2, 2.12, "Lookup", lx_off=0.55, ly_off=0.0, color="#9CA3AF")

    plt.tight_layout(pad=1.0)
    plt.savefig(os.path.join(out_dir, "fig2.png"), dpi=300)
    plt.close(fig)


def make_fig3(out_dir):
    """Naive Full-Token Hashing H(T) vs. Canonical Fingerprinting H(M) & EVM Gas Parity (Table V)."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.8, 4.7))
    fig.patch.set_facecolor("white")
    fig.suptitle(
        "Empirical Registry Bypass Rate & On-Chain EVM Gas Cost: Naive H(T) vs. Canonical H(M)",
        fontsize=11.5, fontweight="bold", color="#0F172A", y=0.98
    )

    # Panel A: Bypass rate comparison across all evaluated malleable classes including Ed25519
    categories = [
        "RS256-2048\n(pad bits)",
        "RS256-4096\n(pad bits)",
        "ES256\n(pad bits)",
        "ES256\n(s-flip)",
        "Ed25519\n(pad bits)",
        "HS256\n(pad bits)"
    ]
    naive_bypass = [100.0] * len(categories)
    canon_bypass = [0.0] * len(categories)

    x = range(len(categories))
    ax1.bar([i - 0.18 for i in x], naive_bypass, width=0.35, color="#EF4444", edgecolor="#991B1B", label="Naive H(T)")
    ax1.bar([i + 0.18 for i in x], canon_bypass, width=0.35, color="#10B981", edgecolor="#047857", label="Canonical H(M)")
    for i in x:
        ax1.text(i - 0.18, 102, "100%", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#991B1B")
        ax1.text(i + 0.18, 2, "0%", ha="center", va="bottom", fontsize=7.8, fontweight="bold", color="#047857")

    ax1.set_title("Registry-Level Bypass Rate (%)", fontsize=10.3, fontweight="bold", pad=8)
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(categories, fontsize=7.5)
    ax1.set_ylim(0, 134)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper center", ncol=2, frameon=True, fontsize=8.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel B: On-chain gas comparison matching Table V and gas_results.json (45,345.6 vs 45,347.4; range 45,336-45,348)
    ops = ["revokeToken()\nNaive H(T)", "revokeToken()\nCanonical H(M)", "isRevoked()\n(eth_call)"]
    gas_vals = [45345.6, 45347.4, 0]
    colors = ["#F59E0B", "#10B981", "#3B82F6"]

    bars = ax2.bar(ops, gas_vals, width=0.46, color=colors, edgecolor="#334155")
    for idx, (b, val) in enumerate(zip(bars, gas_vals)):
        if val > 0:
            note = "(mean; 45,336-45,348)" if idx == 0 else "(mean; +1.8 calldata 0x00)"
            lbl = f"{val:,.1f} gas\n{note}"
        else:
            lbl = "0 gas\n(off-chain eth_call)"
        ax2.text(b.get_x() + b.get_width() / 2, val + 1200, lbl,
                 ha="center", va="bottom", fontsize=7.9, fontweight="bold", color="#1E293B")

    ax2.set_title("On-Chain EVM Gas Cost (Table V, Solidity 0.8.39)", fontsize=10.3, fontweight="bold", pad=8)
    ax2.set_ylim(0, 58000)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    plt.tight_layout(rect=[0, 0, 1, 0.93], pad=1.4)
    plt.savefig(os.path.join(out_dir, "fig3.png"), dpi=300)
    plt.close(fig)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    os.makedirs(out_dir, exist_ok=True)
    make_fig1(out_dir)
    make_fig2(out_dir)
    make_fig3(out_dir)
    print(f"Generated fig1.png, fig2.png, fig3.png in {out_dir}")


if __name__ == "__main__":
    main()
