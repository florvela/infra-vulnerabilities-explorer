"""Tier0 command line interface."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from tier0 import __version__


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tier0",
        description="Build a layered infrastructure exposure map from vulnerability exports.",
    )
    parser.add_argument("--version", action="version", version=f"tier0 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    build_p = sub.add_parser("build", help="Build the interactive HTML map.")
    build_p.add_argument(
        "--hallazgos",
        default="hallazgos",
        help="Directory or file(s) with exports (TSV/CSV). Default: hallazgos/",
        nargs="+",
    )
    build_p.add_argument(
        "--infra",
        default=None,
        help="Optional infra YAML (infrastructure_yamls/prod.yaml) to refine the map.",
    )
    build_p.add_argument(
        "--out",
        default="output/diagram.html",
        help="Output HTML path. Default: output/diagram.html",
    )
    build_p.add_argument(
        "--layout",
        default="layouts",
        help="Layout file, or a folder whose most recent file is applied "
        "(positions + connections from the viewer's 'Export layout'). Default: layouts/",
    )
    build_p.set_defaults(func=_cmd_build)

    args = parser.parse_args(argv)
    return args.func(args)


def _cmd_build(args: argparse.Namespace) -> int:
    from tier0.build import build_diagram
    from tier0.render import render

    paths = args.hallazgos if isinstance(args.hallazgos, list) else [args.hallazgos]
    diagram = build_diagram(paths, args.infra, args.layout)

    if diagram["total_findings"] == 0:
        print("No findings loaded. Check the --hallazgos path and headers.", file=sys.stderr)
        return 1

    out = render(diagram, args.out)

    n_components = len(diagram["components"])
    n_issues = sum(c["issue_count"] for c in diagram["components"])
    layout_line = (
        f"\n  layout applied: {diagram['layout_source']}"
        if diagram.get("layout_source")
        else ""
    )
    print(
        f"Built {out}\n"
        f"  findings: {diagram['total_findings']:,}  "
        f"components: {n_components}  "
        f"deduped issues: {n_issues:,}\n"
        f"  environments: {', '.join(diagram['environments'])}"
        f"{layout_line}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
