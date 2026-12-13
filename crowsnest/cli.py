"""crowsnest command line.

    crowsnest scan --url https://example.com --scope scope.yaml --i-am-authorized
    crowsnest scan --config scan.yaml --i-am-authorized
    crowsnest diff baseline.json current.json --out diff.json

Authorization is mandatory for scans: pass a scope (file, --scope-host, or inside
--config) AND the --i-am-authorized flag affirming written permission.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .checks import REGISTRY, select
from .config import ScanConfig, load_scope
from .diffing import diff, load_findings, retest_new
from .engine import Engine
from .report import FORMATS, render
from .scope import Scope, ScopeError

_AUTH_NOTICE = (
    "crowsnest only tests systems you are authorized to test. Re-run with "
    "--i-am-authorized to confirm you have explicit written permission."
)


def _resolve_config(args: argparse.Namespace) -> ScanConfig:
    if args.config:
        cfg = ScanConfig.load(args.config)
    else:
        if args.scope:
            scope = load_scope(args.scope)
        elif args.scope_host:
            scope = Scope(hosts={h.strip().lower() for h in args.scope_host})
        else:
            raise SystemExit("error: provide --config, --scope <file>, or --scope-host <host>.")
        cfg = ScanConfig(scope=scope)

    # CLI flags override config-file values when given.
    if args.url:
        cfg.targets = list(args.url)
    if args.checks:
        cfg.checks = [c.strip() for c in args.checks.split(",") if c.strip()]
    if args.formats:
        cfg.formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    if args.concurrency is not None:
        cfg.concurrency = args.concurrency
    if args.rate is not None:
        cfg.rate = args.rate
    if args.audit_log:
        cfg.audit_log = args.audit_log
    if args.allow_private:
        cfg.scope.allow_private = True
    return cfg


def _write_outputs(result, cfg: ScanConfig, out: str | None, retest_baseline: str | None) -> None:
    # Optionally filter to only-new findings vs a baseline report.
    if retest_baseline:
        baseline = load_findings(retest_baseline)
        current = [f.to_dict() for f in result.findings]
        keep = {f["fingerprint"] for f in retest_new(baseline, current)}
        result.findings = [f for f in result.findings if f.fingerprint in keep]

    multi = len(cfg.formats) > 1
    for fmt in cfg.formats:
        rendered = render(result, fmt)
        if out:
            path = Path(out)
            if multi:
                path = path.with_suffix(f".{fmt}")
            path.write_text(rendered, encoding="utf-8")
            print(f"wrote {path}", file=sys.stderr)
        else:
            print(rendered)


def _cmd_scan(args: argparse.Namespace) -> int:
    if not args.i_am_authorized:
        print(_AUTH_NOTICE, file=sys.stderr)
        return 2

    cfg = _resolve_config(args)
    if not cfg.targets:
        print("error: no targets. Pass --url or set targets in --config.", file=sys.stderr)
        return 2
    for fmt in cfg.formats:
        if fmt not in FORMATS:
            print(f"error: unknown format {fmt!r}. Choose from {', '.join(FORMATS)}.", file=sys.stderr)
            return 2

    try:
        checks = select(cfg.checks)
    except ValueError as exc:
        print(f"error: {exc}. Known checks: {', '.join(sorted(REGISTRY))}.", file=sys.stderr)
        return 2

    try:
        for t in cfg.targets:
            cfg.scope.check(t)
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    audit = AuditLog(cfg.audit_log)
    engine = Engine(cfg.scope, audit, checks=checks, concurrency=cfg.concurrency, rate_per_sec=cfg.rate)
    result = asyncio.run(engine.scan(cfg.targets))
    _write_outputs(result, cfg, args.out, args.retest_new)

    highest = max((f.severity for f in result.findings), default="info")
    print(f"crowsnest: {len(result.findings)} finding(s), highest severity: {highest}",
          file=sys.stderr)
    return 1 if highest in ("medium", "high", "critical") else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    d = diff(load_findings(args.baseline), load_findings(args.current))
    rendered = json.dumps(d.to_dict(), indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(rendered)
    s = d.to_dict()["summary"]
    print(f"diff: {s['new']} new, {s['fixed']} fixed, {s['unchanged']} unchanged", file=sys.stderr)
    return 1 if s["new"] else 0


def _cmd_checks(_args: argparse.Namespace) -> int:
    for cid, cls in sorted(REGISTRY.items()):
        print(f"{cid:24} {cls.mode:8} {cls.title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="crowsnest", description="Safe web security hygiene scanner.")
    p.add_argument("--version", action="version", version=f"crowsnest {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan authorized targets")
    scan.add_argument("--url", action="append", help="target URL (repeatable)")
    scan.add_argument("--config", help="scan profile (yaml/json): scope + settings + checks")
    scan.add_argument("--scope", help="scope file with authorized hosts")
    scan.add_argument("--scope-host", action="append", help="authorize a single host (repeatable)")
    scan.add_argument("--allow-private", action="store_true", help="permit private/loopback targets")
    scan.add_argument("--i-am-authorized", action="store_true", help="affirm written authorization")
    scan.add_argument("--checks", help=f"comma list; default all. Known: {', '.join(sorted(REGISTRY))}")
    scan.add_argument("--formats", help=f"comma list: {', '.join(FORMATS)}")
    scan.add_argument("--out", help="output path (suffix added per format if multiple)")
    scan.add_argument("--retest-new", help="keep only findings new vs this baseline JSON report")
    scan.add_argument("--audit-log", help="append-only JSONL audit trail path")
    scan.add_argument("--concurrency", type=int, default=None)
    scan.add_argument("--rate", type=float, default=None, help="max requests/sec")
    scan.set_defaults(func=_cmd_scan)

    dcmd = sub.add_parser("diff", help="diff two JSON reports")
    dcmd.add_argument("baseline")
    dcmd.add_argument("current")
    dcmd.add_argument("--out", help="write diff JSON here")
    dcmd.set_defaults(func=_cmd_diff)

    lc = sub.add_parser("checks", help="list available checks")
    lc.set_defaults(func=_cmd_checks)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
