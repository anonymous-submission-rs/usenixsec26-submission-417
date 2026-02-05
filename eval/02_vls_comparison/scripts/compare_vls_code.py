#!/usr/bin/env python3
"""Static complexity comparison: Remote Signer vs VLS (code-based).

This script supports the paper's *implementation simplification* claim using
direct measurements of Rust source code, rather than comparing documentation
to hand-curated lists.

Default metrics:
  - Rust SLOC: non-empty, non-comment source lines
  - fn_count: number of Rust `fn` items (regex-based approximation)

The script intentionally does **not** attempt to interpret semantics of checks;
it quantifies the *code footprint* of verification logic.

Usage:
  python3 scripts/compare_vls_code.py \
    --vls /path/to/validating-lightning-signer \
    --rs  remote-signer \
    --out eval/02_vls_comparison/output/generated/vls_code_metrics.json

If --vls is omitted or the path does not exist, the script emits RS-only metrics
and marks VLS as missing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable, List, Optional, Tuple


FN_RE = re.compile(r"^\s*(pub\s+)?(async\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")

CHECK_PREFIXES = ("check_", "verify_", "validate_", "policy_")


DEFAULT_EXCLUDES = {
    "target",
    ".git",
    ".github",
    "tests",
    "benches",
    "examples",
    "fuzz",
    "contrib",
    "docs",
}


def resolve_vls_root(vls_root: Path) -> Path:
    """Resolve the actual VLS repository root.

    In this artifact we sometimes vendor VLS under a versioned subdirectory,
    e.g., `third_party/vls_src/validating-lightning-signer-0.14.0/`.
    This helper makes `--vls third_party/vls_src` work out of the box.
    """

    # If this directory already looks like the repo root, keep it.
    if (vls_root / "Cargo.toml").exists() and (vls_root / "vls-core").exists():
        return vls_root

    # Otherwise, look one level down for a plausible repo root.
    try:
        children = [p for p in vls_root.iterdir() if p.is_dir()]
    except FileNotFoundError:
        return vls_root

    for child in children:
        if (child / "Cargo.toml").exists() and (child / "vls-core").exists():
            return child

    return vls_root


@dataclass
class Metrics:
    rust_files: int
    sloc: int
    fn_count: int
    check_fn_count: int


def iter_rust_files(root: Path, *, excludes: set[str]) -> Iterable[Path]:
    for p in root.rglob("*.rs"):
        parts = set(p.parts)
        if parts & excludes:
            continue
        yield p


def sloc_and_fn_count(path: Path) -> Tuple[int, int, int]:
    """Compute (SLOC, fn_count, check_fn_count) for a single Rust file.

    SLOC is computed by removing:
      - blank lines
      - lines that are `//...` comments
      - block-comment-only lines (heuristic)

    fn_count uses a regex that matches typical Rust function items.
    """
    sloc = 0
    fn_count = 0
    check_fn_count = 0
    in_block = False
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()

        # fn counting (before comment stripping, but after whitespace trim)
        m = FN_RE.match(raw)
        if m:
            fn_count += 1
            name = m.group("name")
            if name.startswith(CHECK_PREFIXES):
                check_fn_count += 1

        if not line:
            continue
        if in_block:
            if "*/" in line:
                in_block = False
            continue
        if line.startswith("/*"):
            if "*/" not in line:
                in_block = True
            continue
        if line.startswith("//"):
            continue
        sloc += 1
    return sloc, fn_count, check_fn_count


def measure(root: Path, *, excludes: set[str]) -> Metrics:
    files = list(iter_rust_files(root, excludes=excludes))
    total_sloc = 0
    total_fn = 0
    total_check_fn = 0
    for f in files:
        s, n, c = sloc_and_fn_count(f)
        total_sloc += s
        total_fn += n
        total_check_fn += c
    return Metrics(
        rust_files=len(files),
        sloc=total_sloc,
        fn_count=total_fn,
        check_fn_count=total_check_fn,
    )


def choose_vls_roots(vls_root: Path) -> List[Path]:
    """Select default VLS subtrees to measure.

    We prefer the crates that implement signer-side validation logic. If those
    are not present (e.g., different snapshot layout), we fall back to `src/`
    or ultimately the entire repository.
    """
    vls_root = resolve_vls_root(vls_root)

    candidates = [
        vls_root / "vls-core" / "src",
        vls_root / "vls-protocol-signer" / "src",
        vls_root / "vls-frontend" / "src",
        vls_root / "src",
    ]
    roots = [p for p in candidates if p.exists() and p.is_dir()]
    if roots:
        return roots
    return [vls_root]


def reduction_ratio(smaller: int, larger: int) -> Optional[float]:
    if larger <= 0:
        return None
    return 1.0 - (smaller / larger)


def fmt_ratio(r: Optional[float]) -> str:
    if r is None:
        return "N/A"
    return f"{r:.3f} ({r*100:.1f}%)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rs", default="remote-signer", help="Path to this artifact's remote-signer crate")
    ap.add_argument("--vls", default=None, help="Path to VLS (validating-lightning-signer) snapshot")
    ap.add_argument(
        "--out",
        default="eval/02_vls_comparison/output/generated/vls_code_metrics.json",
        help="Output JSON path",
    )
    args = ap.parse_args()

    # Repo root (this file lives under eval/02_vls_comparison/scripts/).
    root = Path(__file__).resolve().parents[3]
    rs_root = (root / args.rs).resolve()
    rs_src = rs_root / "src"

    out_path = (root / args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    rs_metrics = measure(rs_src, excludes=DEFAULT_EXCLUDES)

    payload = {
        "rs": {
            "path": os.path.relpath(rs_src, root),
            **asdict(rs_metrics),
        },
        "vls": None,
        "comparison": None,
        "notes": [
            "SLOC excludes blank lines, // comments, and block-comment-only lines (heuristic).",
            "fn_count is regex-based; it approximates Rust function items.",
            "check_fn_count is a heuristic: fn names with prefixes check_/verify_/validate_/policy_.",
            "VLS signer-scope roots default to: vls-core/src, vls-protocol-signer/src, vls-frontend/src; falls back to src/ or repo root.",
            "When VLS is vendored under a versioned subdirectory, the script resolves the actual repo root automatically.",
        ],
    }

    if args.vls is not None:
        vls_root = Path(args.vls).resolve()
        if vls_root.exists():
            resolved_root = resolve_vls_root(vls_root)

            # Signer-scope metrics (apples-to-apples against remote-signer/src).
            vls_roots = choose_vls_roots(resolved_root)
            vls_metrics_list = [measure(p, excludes=DEFAULT_EXCLUDES) for p in vls_roots]
            vls_signer_metrics = Metrics(
                rust_files=sum(m.rust_files for m in vls_metrics_list),
                sloc=sum(m.sloc for m in vls_metrics_list),
                fn_count=sum(m.fn_count for m in vls_metrics_list),
                check_fn_count=sum(m.check_fn_count for m in vls_metrics_list),
            )

            # Repo-scope metrics (context): all Rust under VLS root with standard excludes.
            vls_repo_metrics = measure(resolved_root, excludes=DEFAULT_EXCLUDES)

            payload["vls"] = {
                "path_requested": str(vls_root),
                "path_resolved": str(resolved_root),
                "signer_scope": {
                    "roots_measured": [str(p) for p in vls_roots],
                    **asdict(vls_signer_metrics),
                },
                "repo_scope": {
                    **asdict(vls_repo_metrics),
                },
            }

            payload["comparison"] = {
                "signer_scope": {
                    "sloc_reduction": reduction_ratio(rs_metrics.sloc, vls_signer_metrics.sloc),
                    "fn_reduction": reduction_ratio(rs_metrics.fn_count, vls_signer_metrics.fn_count),
                    "check_fn_reduction": reduction_ratio(rs_metrics.check_fn_count, vls_signer_metrics.check_fn_count),
                },
                "repo_scope": {
                    "sloc_reduction": reduction_ratio(rs_metrics.sloc, vls_repo_metrics.sloc),
                    "fn_reduction": reduction_ratio(rs_metrics.fn_count, vls_repo_metrics.fn_count),
                    "check_fn_reduction": reduction_ratio(rs_metrics.check_fn_count, vls_repo_metrics.check_fn_count),
                },
            }
        else:
            payload["vls"] = {
                "path": str(vls_root),
                "missing": True,
            }
    else:
        payload["vls"] = {
            "missing": True,
        }

    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Also emit a small Markdown summary for easy inclusion.
    md_path = out_path.with_suffix(".md")
    lines: List[str] = []
    lines.append("# Code-based complexity metrics (RS vs VLS)\n")
    lines.append(f"- RS source: `{payload['rs']['path']}`")
    lines.append(f"  - Rust files: {payload['rs']['rust_files']}")
    lines.append(f"  - SLOC: {payload['rs']['sloc']}")
    lines.append(f"  - fn_count: {payload['rs']['fn_count']}\n")
    lines.append(f"  - check_fn_count: {payload['rs']['check_fn_count']}\n")

    vls = payload.get("vls")
    if vls and not vls.get("missing", False):
        lines.append(f"- VLS source (requested): `{vls['path_requested']}`")
        lines.append(f"- VLS source (resolved): `{vls['path_resolved']}`\n")

        signer = vls.get("signer_scope") or {}
        lines.append("## VLS signer-scope metrics\n")
        roots = signer.get("roots_measured", [])
        if roots:
            lines.append("- Roots measured:")
            for r in roots:
                lines.append(f"  - `{r}`")
        lines.append(f"- Rust files: {signer.get('rust_files')}")
        lines.append(f"- SLOC: {signer.get('sloc')}")
        lines.append(f"- fn_count: {signer.get('fn_count')}")
        lines.append(f"- check_fn_count: {signer.get('check_fn_count')}\n")

        repo = vls.get("repo_scope") or {}
        lines.append("## VLS repo-scope metrics (context)\n")
        lines.append(f"- Rust files: {repo.get('rust_files')}")
        lines.append(f"- SLOC: {repo.get('sloc')}")
        lines.append(f"- fn_count: {repo.get('fn_count')}")
        lines.append(f"- check_fn_count: {repo.get('check_fn_count')}\n")

        cmp = payload.get("comparison") or {}
        lines.append("## Reductions (RS vs VLS)\n")
        sc = cmp.get("signer_scope") or {}
        lines.append("### Against VLS signer-scope\n")
        lines.append(f"- SLOC reduction: {fmt_ratio(sc.get('sloc_reduction'))}")
        lines.append(f"- fn_count reduction: {fmt_ratio(sc.get('fn_reduction'))}")
        lines.append(f"- check_fn_count reduction: {fmt_ratio(sc.get('check_fn_reduction'))}\n")

        rc = cmp.get("repo_scope") or {}
        lines.append("### Against VLS repo-scope (context)\n")
        lines.append(f"- SLOC reduction: {fmt_ratio(rc.get('sloc_reduction'))}")
        lines.append(f"- fn_count reduction: {fmt_ratio(rc.get('fn_reduction'))}")
        lines.append(f"- check_fn_count reduction: {fmt_ratio(rc.get('check_fn_reduction'))}\n")
    else:
        lines.append("- VLS source: (missing)\n")
        lines.append("Provide `--vls /path/to/validating-lightning-signer` to compute comparative numbers.")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"[compare_vls_code] Wrote {out_path.relative_to(root)} and {md_path.relative_to(root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
