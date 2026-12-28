"""crowsnest command line.

    crowsnest scan  --url https://example.com --scope scope.yaml --i-am-authorized
    crowsnest scan  --config scan.yaml --i-am-authorized
    crowsnest diff  baseline.json current.json --out diff.json
    crowsnest mobile app.apk --formats html --out mobile
    crowsnest fix report.json --for nginx
    crowsnest checks

    crowsnest discover example.com      public records only, contacts nothing
    crowsnest verify   example.com      prove you control the domain
    crowsnest watch    example.com      discover, check, and report what changed

Authorization is mandatory for scans: pass a scope (file, --scope-host, or inside
--config) AND the --i-am-authorized flag affirming written permission. `watch` contacts
sites only after a DNS record proves control of the domain.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .checks import REGISTRY, select
from .config import ScanConfig, load_scope
from .diffing import diff, load_findings, retest_new
from .engine import Engine, ScanResult
from .findings import SEVERITIES
from .harden import SERVERS as HARDEN_FOR
from .report import FORMATS, render
from .scope import Scope, ScopeError

_AUTH_NOTICE = (
    "crowsnest only tests systems you are authorized to test. Re-run with "
    "--i-am-authorized to confirm you have explicit written permission."
)


def _parse_headers(items: list[str] | None) -> dict:
    out: dict = {}
    for raw in items or []:
        if ":" not in raw:
            raise SystemExit(f"error: --header must be 'Key: Value', got {raw!r}")
        k, v = raw.split(":", 1)
        out[k.strip()] = v.strip()
    return out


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
    if args.cve:
        cfg.cve_enabled = True
    cfg.auth_headers.update(_parse_headers(args.header))

    # Expand OpenAPI spec into additional targets.
    spec_src = args.openapi or cfg.openapi.get("source")
    if spec_src:
        from .openapi import expand_from_file
        base = args.openapi_base or cfg.openapi.get("base_url")
        new_targets = expand_from_file(spec_src, base)
        cfg.targets = list(dict.fromkeys(cfg.targets + new_targets))
    return cfg


def _maybe_explain(cfg: ScanConfig, result: ScanResult, enabled: bool) -> None:
    if not enabled:
        return
    from .ai import FakeProvider, OpenAICompatibleProvider, explain_findings
    prov = cfg.ai.get("provider")
    if prov in ("openai", "openai-compatible"):
        provider = OpenAICompatibleProvider(
            model=cfg.ai.get("model", "gpt-4o-mini"),
            api_key_env=cfg.ai.get("api_key_env", "OPENAI_API_KEY"),
            base_url=cfg.ai.get("base_url", "https://api.openai.com/v1"),
        )
    else:
        provider = FakeProvider()
    remediation = explain_findings(provider, result.findings,
                                   cfg.ai.get("min_severity", "low"))
    for f in result.findings:
        extra = remediation.get(f.fingerprint)
        if extra:
            f.remediation = f"{f.remediation}\n\nAI remediation: {extra}"


def _write_outputs(result, formats, out, retest_baseline) -> None:
    if retest_baseline:
        baseline = load_findings(retest_baseline)
        current = [f.to_dict() for f in result.findings]
        keep = {f["fingerprint"] for f in retest_new(baseline, current)}
        result.findings = [f for f in result.findings if f.fingerprint in keep]
    multi = len(formats) > 1
    for fmt in formats:
        rendered = render(result, fmt)
        if out:
            path = Path(out)
            if multi:
                path = path.with_suffix(f".{fmt}")
            path.write_text(rendered, encoding="utf-8")
            print(f"wrote {path}", file=sys.stderr)
        else:
            print(rendered)


def _accepted(path: str | None) -> list:
    """Accepted risks still in force. Entries that ran out are named, so nobody wonders why they are back."""
    if not path:
        return []
    from datetime import datetime, timezone

    from .accepted import AcceptedError, load
    try:
        live, over = load(path, datetime.now(timezone.utc).date())
    except AcceptedError as exc:
        raise SystemExit(f"error: {exc}")
    for entry in over:
        print(f"accepted risk ran out on {entry.until}: {entry.check or entry.fingerprint} ({entry.reason})",
              file=sys.stderr)
    return live


def _cmd_scan(args: argparse.Namespace) -> int:
    if not args.i_am_authorized:
        print(_AUTH_NOTICE, file=sys.stderr)
        return 2

    cfg = _resolve_config(args)
    if not cfg.targets:
        print("error: no targets. Pass --url, --openapi, or set targets in --config.", file=sys.stderr)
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

    entries = _accepted(args.accept)
    audit = AuditLog(cfg.audit_log)
    engine = Engine(
        cfg.scope, audit, checks=checks, concurrency=cfg.concurrency, rate_per_sec=cfg.rate,
        auth_headers=cfg.auth_headers or None, auth_cookies=cfg.auth_cookies or None,
        cve_enabled=cfg.cve_enabled, pages=max(1, args.pages),
    )
    result = asyncio.run(engine.scan(cfg.targets))
    if entries:
        from .accepted import split
        kept, lived_with = split([f.to_dict() for f in result.findings], entries)
        keep = {f["fingerprint"] for f in kept}
        result.findings = [f for f in result.findings if f.fingerprint in keep]
        print(f"accepted for now and left out: {len(lived_with)} finding(s)", file=sys.stderr)
    _maybe_explain(cfg, result, args.explain)
    _write_outputs(result, cfg.formats, args.out, args.retest_new)

    if cfg.notify:
        from .notify import dispatch
        sent = dispatch(result, cfg.notify)
        if sent:
            print(f"notified: {', '.join(sent)}", file=sys.stderr)

    highest = _highest(result.findings)
    print(f"crowsnest: {len(result.findings)} finding(s), highest severity: {highest}", file=sys.stderr)
    for note in result.notes:
        print(f"crowsnest: {note}", file=sys.stderr)
    if result.errors:
        print(f"crowsnest: {len(result.errors)} request(s) or check(s) did not finish, listed under errors in the "
              "JSON report", file=sys.stderr)
    if len(result.errors) >= len(cfg.targets) and not result.completed:
        return 2  # nothing was looked at, which is not the same as nothing found
    return 0 if args.fail_on == "never" or not result.findings else int(
        SEVERITIES.index(highest) >= SEVERITIES.index(args.fail_on))


def _highest(findings) -> str:
    return max((f.severity for f in findings), default="info", key=SEVERITIES.index)


def _cmd_mobile(args: argparse.Namespace) -> int:
    from .mobile import analyze
    formats = [f.strip() for f in (args.formats or "json").split(",") if f.strip()]
    for fmt in formats:
        if fmt not in FORMATS:
            print(f"error: unknown format {fmt!r}.", file=sys.stderr)
            return 2
    findings = analyze(args.path)
    result = ScanResult(targets=[args.path], findings=findings)
    _write_outputs(result, formats, args.out, None)
    highest = _highest(findings)
    print(f"crowsnest mobile: {len(findings)} finding(s), highest severity: {highest}",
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


def _domain(text: str) -> str:
    from .surface.names import DomainError, parse_domain
    try:
        return parse_domain(text)
    except DomainError as exc:
        raise SystemExit(f"error: {exc}")


def _formats(text: str | None) -> list[str]:
    from .surface.render import FORMATS as known
    formats = [f.strip() for f in (text or "").split(",") if f.strip()]
    for fmt in formats:
        if fmt not in known:
            raise SystemExit(f"error: unknown format {fmt!r}. Choose from {', '.join(known)}.")
    return formats


def _send_alerts(doc: dict) -> None:
    """Slack or Discord, only when something changed. Webhooks come from the environment
    so they stay out of shell history and config files."""
    import httpx

    from .notify import send_webhook
    from .surface.render import alert_text
    if not doc["changes"]:
        return
    text = alert_text(doc)
    for env, style in (("CROWSNEST_SLACK_WEBHOOK", "slack"), ("CROWSNEST_DISCORD_WEBHOOK", "discord")):
        url = os.environ.get(env)
        if not url:
            continue
        try:
            status = send_webhook(url, text[:1900], style=style)
            print(f"{style}: {'sent' if status < 300 else f'refused, HTTP {status}'}", file=sys.stderr)
        except httpx.HTTPError as exc:
            print(f"{style}: not sent ({type(exc).__name__})", file=sys.stderr)
    _send_email_alert(text)


def _send_email_alert(text: str) -> None:
    """SMTP alert when CROWSNEST_SMTP_HOST and CROWSNEST_EMAIL_TO are set. Credentials come
    from the environment, so they stay out of config files and shell history."""
    host = os.environ.get("CROWSNEST_SMTP_HOST")
    recipients = [r.strip() for r in os.environ.get("CROWSNEST_EMAIL_TO", "").split(",") if r.strip()]
    if not host or not recipients:
        return
    from .notify import send_email
    try:
        send_email(text, smtp_host=host, smtp_port=int(os.environ.get("CROWSNEST_SMTP_PORT", "587")),
                   sender=os.environ.get("CROWSNEST_EMAIL_FROM", recipients[0]), recipients=recipients,
                   username=os.environ.get("CROWSNEST_SMTP_USER", ""),
                   password=os.environ.get("CROWSNEST_SMTP_PASSWORD", ""))
        print("email: sent", file=sys.stderr)
    except (OSError, ValueError) as exc:
        print(f"email: not sent ({type(exc).__name__})", file=sys.stderr)


def _surface(args: argparse.Namespace, contact_sites: bool) -> int:
    from .surface import ownership, render as surface_render
    from .surface.snapshot import SnapshotError, Store
    from .surface.watch import Options, Watcher, default_audit

    domain = _domain(args.domain)
    formats = _formats(args.formats)
    if formats and not args.out:
        raise SystemExit("error: --formats needs --out, the file name to write to.")
    store = Store(args.state, domain) if contact_sites else None
    options = Options(
        sources=[s.strip() for s in args.sources.split(",") if s.strip()] if args.sources else None,
        max_hosts=args.max_hosts, bbot_files=args.import_bbot or [],
        nuclei_files=args.import_nuclei or [], lookalikes=args.lookalikes,
        cert_watch=not args.no_cert_watch,
    )
    audit = AuditLog()
    if contact_sites:
        options.pages, options.rate = max(1, args.pages), args.rate
        options.common_names, options.cve = args.common_names, args.cve
        options.accepted = _accepted(args.accept)
        store.dir.mkdir(parents=True, exist_ok=True)
        audit = AuditLog(args.audit_log or default_audit(store))
    try:
        watcher = Watcher(domain, options, store, audit,
                          say=lambda text: print(f"{text}...", file=sys.stderr))
        doc = asyncio.run(watcher.run(ownership.load_key() if contact_sites else None))
    except (SnapshotError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(surface_render.to_terminal(doc))
    for fmt in formats:
        path = Path(args.out)
        path = path.with_name(f"{path.name}.{fmt}") if len(formats) > 1 or not path.suffix else path
        path.write_text(surface_render.render(doc, fmt), encoding="utf-8")
        print(f"wrote {path}", file=sys.stderr)
    if not contact_sites:
        return 0
    _send_alerts(doc)
    serious = [f for f in doc["findings"] if f["severity"] in ("medium", "high", "critical")]
    if args.fail_on == "any":
        return 1 if serious else 0
    if args.fail_on == "new":
        fresh = any(c["kind"] == "finding-new" for c in doc["changes"])
        return 1 if fresh and any(f["first_seen"] == f["last_seen"] for f in serious) else 0
    return 0


def _cmd_discover(args: argparse.Namespace) -> int:
    return _surface(args, contact_sites=False)


def _cmd_watch(args: argparse.Namespace) -> int:
    return _surface(args, contact_sites=True)


def _cmd_verify(args: argparse.Namespace) -> int:
    import httpx

    from .surface import ownership
    from .surface.dns import Resolver
    domain = _domain(args.domain)
    try:
        key = ownership.load_key()
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    async def check() -> str | None:
        async with httpx.AsyncClient() as client:
            return await ownership.verified_by(Resolver(client), domain, key)

    proven = asyncio.run(check())
    if proven:
        print(f"{domain} is verified" + (f" through {proven}." if proven != domain else "."))
        return 0
    print(f"""{domain} is not verified yet. Add this record where you manage its DNS:

  Type   TXT
  Name   {ownership.LABEL}.{domain}
  Value  {ownership.token(domain, key)}

Then run this command again. New records usually show up within a few minutes.
The value only works on this machine. To use it in CI, store the contents of
{ownership.key_path()} as the secret {ownership.ENV_KEY}.""")
    return 1


def _cmd_fix(args: argparse.Namespace) -> int:
    from .harden import load, write
    try:
        findings = load(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: {args.report}: {exc}", file=sys.stderr)
        return 2
    settings, notes = write(findings, args.server)
    if args.out and settings:
        Path(args.out).write_text(settings + "\n", encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(settings or f"Nothing in this report is fixed in the {args.server} settings.")
    for note in notes:
        print(f"- {note}", file=sys.stderr)
    return 0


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
    scan.add_argument("--header", action="append", help="auth header 'Key: Value' (repeatable)")
    scan.add_argument("--openapi", help="OpenAPI/Swagger spec file; expands into targets")
    scan.add_argument("--openapi-base", help="base URL override for the OpenAPI spec")
    scan.add_argument("--cve", action="store_true", help="look up the versions a site shows at OSV and NVD (sends product names and versions, "
                           "never the address)")
    scan.add_argument("--explain", action="store_true", help="add AI remediation guidance (opt-in)")
    scan.add_argument("--formats", help=f"comma list: {', '.join(FORMATS)}")
    scan.add_argument("--out", help="output path (suffix added per format if multiple)")
    scan.add_argument("--retest-new", help="keep only findings new vs this baseline JSON report")
    scan.add_argument("--audit-log", help="append-only JSONL audit trail path")
    scan.add_argument("--concurrency", type=int, default=None)
    scan.add_argument("--rate", type=float, default=None, help="max requests/sec")
    scan.add_argument("--pages", type=int, default=1,
                      help="pages to read per site, following its own links and robots.txt (default 1)")
    scan.add_argument("--accept", metavar="FILE", help="risks you accept for now, each with a reason and an end date")
    scan.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="medium",
                      help="exit 1 when a finding is at least this severe (default medium)")
    scan.set_defaults(func=_cmd_scan)

    mob = sub.add_parser("mobile", help="static analysis of an APK/IPA/plist/dir")
    mob.add_argument("path", help="path to .apk, .ipa, Info.plist, or an extracted directory")
    mob.add_argument("--formats", help=f"comma list: {', '.join(FORMATS)}")
    mob.add_argument("--out", help="output path")
    mob.set_defaults(func=_cmd_mobile)

    dcmd = sub.add_parser("diff", help="diff two JSON reports")
    dcmd.add_argument("baseline")
    dcmd.add_argument("current")
    dcmd.add_argument("--out", help="write diff JSON here")
    dcmd.set_defaults(func=_cmd_diff)

    def surface_options(cmd: argparse.ArgumentParser) -> None:
        cmd.add_argument("domain", help="a domain, e.g. example.com")
        cmd.add_argument("--formats", help="comma list: html, md, json, sarif, csv, junit")
        cmd.add_argument("--out", help="report file name (a suffix is added per format if several)")
        cmd.add_argument("--sources", help="comma list of public sources to use; default all available")
        cmd.add_argument("--import-bbot", action="append", metavar="OUTPUT_JSON",
                         help="add names and findings from a BBOT scan (repeatable)")
        cmd.add_argument("--import-nuclei", action="append", metavar="JSONL",
                         help="add findings from a Nuclei -jsonl scan (repeatable)")
        cmd.add_argument("--lookalikes", action="store_true",
                         help="look for registered domains that impersonate yours")
        cmd.add_argument("--no-cert-watch", action="store_true",
                         help="skip the certificate transparency check")
        cmd.add_argument("--max-hosts", type=int, default=1000)

    disc = sub.add_parser("discover", help="find a domain's hosts from public records; contacts nothing")
    surface_options(disc)
    disc.set_defaults(func=_cmd_discover)

    ver = sub.add_parser("verify", help="prove you control a domain, so watch may check its sites")
    ver.add_argument("domain")
    ver.set_defaults(func=_cmd_verify)

    w = sub.add_parser("watch", help="discover, check verified sites, and report what changed")
    surface_options(w)
    w.add_argument("--state", help="folder for saved runs (default: your user data folder)")
    w.add_argument("--pages", type=int, default=10, help="pages to read per site (default 10)")
    w.add_argument("--rate", type=float, default=5.0, help="max requests/sec to any one host")
    w.add_argument("--common-names", action="store_true",
                   help="also ask public DNS whether everyday names (staging, vpn, ...) exist")
    w.add_argument("--cve", action="store_true", help="look up the versions your sites show at OSV and NVD (sends product names and versions, "
                        "never an address)")
    w.add_argument("--accept", metavar="FILE", help="risks you accept for now, each with a reason and an end date")
    w.add_argument("--fail-on", choices=("new", "any", "never"), default="new",
                   help="exit 1 on new problems of medium severity or above (default), any, or never")
    w.add_argument("--audit-log", help="append-only JSONL audit trail path (default: with the saved runs)")
    w.set_defaults(func=_cmd_watch)

    fx = sub.add_parser("fix", help="turn a JSON report into settings to paste into your server or host")
    fx.add_argument("report", help="JSON report from scan or watch")
    fx.add_argument("--for", dest="server", required=True, choices=HARDEN_FOR)
    fx.add_argument("--out", help="write the settings here instead of printing them")
    fx.set_defaults(func=_cmd_fix)

    lc = sub.add_parser("checks", help="list available checks")
    lc.set_defaults(func=_cmd_checks)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
