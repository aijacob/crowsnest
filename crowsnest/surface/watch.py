"""One run, start to finish: discover, check, compare, remember."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .. import __version__, accepted, kev
from ..audit import AuditLog
from ..checks import REGISTRY, select
from ..checks import _htmlutil as H
from ..checks.third_party import outside_hosts
from ..engine import Engine
from ..findings import SEVERITIES, Finding, dedupe, normalize_url
from ..http import USER_AGENT
from ..scope import Scope
from . import bbot, certs, nuclei, ownership, posture, providers, snapshot, typosquat
from .discover import Discovery, DomainFacts, Host
from .dns import Resolver
from .names import extract

_TEST_NAME = re.compile(r"(?:^|[.-])(?:dev|develop|development|staging|stage|stg|test|testing|uat|qa|"
                        r"preprod|sandbox|old|backup)\d*(?=[.-])")
_TITLE = re.compile(r"<title[^<>]*>([^<]{0,500})", re.IGNORECASE)
WEB_ROUNDS = 3


@dataclass
class Options:
    pages: int = 10
    rate: float = 5.0  # requests per second to any one host
    concurrency: int = 4
    max_hosts: int = 1000
    sources: list[str] | None = None
    common_names: bool = False
    site_checks: bool = True
    cve: bool = False
    bbot_files: list[str] = field(default_factory=list)
    nuclei_files: list[str] = field(default_factory=list)
    cert_watch: bool = True
    lookalikes: bool = False
    allow_private: bool = False
    accepted: list[accepted.Entry] = field(default_factory=list)


@dataclass
class Sites:
    """What the site scan saw."""
    findings: list[Finding] = field(default_factory=list)
    completed: set[tuple[str, str]] = field(default_factory=set)
    scanned: set[str] = field(default_factory=set)
    unreachable: dict[str, str] = field(default_factory=dict)


def describe_page(url: str, resp: httpx.Response) -> dict:
    title = _TITLE.search(H.body_text(resp, 200_000)) if H.is_html(resp) else None
    landed = str(resp.request.url)
    location = resp.headers.get("location", "") if resp.is_redirect else ""
    moved = location or (landed if urlsplit(landed).hostname != urlsplit(url).hostname else "")
    return {
        "url": url, "status": resp.status_code,
        "title": " ".join(html.unescape(title.group(1)).split())[:120] if title else "",
        "server": resp.headers.get("server", "")[:80],
        "redirects_to": moved[:300],
        "login": bool(re.search(r"""type\s*=\s*["']?password""", H.body_text(resp, 500_000), re.IGNORECASE)),
    }


class Watcher:
    """Runs everything for one domain. `transport` and `scope_resolver` exist for tests."""

    def __init__(self, domain: str, options: Options | None = None, store: snapshot.Store | None = None,
                 audit: AuditLog | None = None, transport: httpx.AsyncBaseTransport | None = None,
                 scope_resolver=None, say=lambda text: None):
        self.domain, self.opt = domain, options or Options()
        self.store, self.audit = store, audit or AuditLog()
        self.transport, self.say = transport, say
        self._certs: list[dict] = []
        self._certs_ok = False
        self._lookalikes_run = False
        self._exploited: frozenset[str] = frozenset()
        self.scope = Scope(hosts={domain, f"*.{domain}"}, allow_private=self.opt.allow_private)
        if scope_resolver:
            self.scope.resolver = scope_resolver
        self.sites = Sites()

    async def run(self, key: str | None) -> dict:
        """`key` is the ownership key. Without it only public records are read."""
        started = datetime.now(timezone.utc)
        previous = self.store.latest() if self.store else None
        async with httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, transport=self.transport) as client:
            dns = Resolver(client)
            proven = await ownership.verified_by(dns, self.domain, key) if key else None
            found = Discovery(client, dns, self.domain, self.opt.max_hosts)
            found.add([self.domain], "you")
            if previous:
                found.add([n for n, h in previous["hosts"].items() if h["state"] != "gone"], "last-run")
            imported: list[Finding] = []
            for loader, paths in ((bbot.load, self.opt.bbot_files), (nuclei.load, self.opt.nuclei_files)):
                for path in paths:
                    names, findings = loader(path, self.domain)
                    found.add(names, "bbot" if loader is bbot.load else "nuclei")
                    imported += findings

            self.say("Reading public records")
            await found.from_sources(self.opt.sources)
            facts = await found.facts()
            await found.settle()
            if proven and self.opt.common_names:
                self.say("Asking public DNS for everyday names")
                await found.try_common_names()
                await found.settle()
            await found.find_wildcards()
            await found.exposure()
            await found.settle()

            if proven and self.opt.site_checks:
                await self._check_sites(found, previous)
                await found.exposure()

            seen = {c for h in found.hosts.values() for c in h.cves}
            if seen:
                self.say("Reading CISA's list of exploited flaws")
                listed = await kev.load(client)
                # When the list can't be read, what the last run knew still holds.
                self._exploited = frozenset(seen & (listed if listed is not None
                                                    else set((previous or {}).get("known_exploited", []))))

            if self.opt.cert_watch:
                self.say("Reading certificate transparency logs")
                found_certs, ok = await certs.recent(client, self.domain)
                current = [c.to_dict() for c in found_certs]
                previous_certs = (previous or {}).get("certs", [])
                # crt.sh is flaky and sometimes answers 200 with an empty body. Never let an
                # empty or failed read replace a baseline that already has certificates: doing
                # so would flag every certificate as new on the next good run. Keep the old
                # baseline and mark the watch paused instead.
                if ok and (current or not previous_certs):
                    self._certs, self._certs_ok = current, True
                else:
                    self._certs, self._certs_ok = previous_certs, False
            extra: list[Finding] = []
            if self.opt.lookalikes:
                self.say("Checking for lookalike domains")
                looks, complete = await typosquat.find(dns, self.domain)
                # Only a complete scan may retire a lookalike seen before; a flaky one
                # reports what it found but never declares a missing one gone.
                self._lookalikes_run = complete
                extra = [self._lookalike_finding(l) for l in looks]

        verdict = posture.judge(facts, list(found.hosts.values()), exploited=self._exploited)
        self._judge_sites(found, verdict)
        findings = dedupe(verdict.findings + self.sites.findings + imported + extra)
        return self._assemble(started, previous, proven, found, facts, verdict, findings)

    def _lookalike_finding(self, look: typosquat.Lookalike) -> Finding:
        mail = " and is set up to receive mail" if look.has_mx else ""
        return Finding(
            check_id="lookalike-domain", title="Lookalike domain is registered",
            severity="low" if look.has_mx else "info", url=f"dns://{look.name}/",
            evidence=f"{look.name} resolves to {', '.join(look.ips[:3]) or 'a host'}{mail}.",
            remediation="Check who owns it. If it is not you, watch it for phishing and consider "
                        "registering it defensively or filing a takedown.",
            confidence="tentative", key=look.name)

    # ---- the only part that contacts your sites ----

    async def _check_sites(self, found: Discovery, previous: dict | None) -> None:
        revisit: dict[str, list[str]] = {}
        for f in (previous or {}).get("findings", []):
            check = REGISTRY.get(f["check_id"])
            if check and check.per_page:
                revisit.setdefault(urlsplit(f["url"]).hostname or "", []).append(f["url"])
        for _ in range(WEB_ROUNDS):
            todo = sorted(n for n, h in found.hosts.items()
                          if h.state == "live" and n not in self.sites.scanned
                          and (self.opt.allow_private or not h.private))
            if not todo:
                return
            self.sites.scanned |= set(todo)
            self.say(f"Checking {len(todo)} site{'s' if len(todo) != 1 else ''}")
            failed = await self._scan(found, [f"https://{n}/" for n in todo], revisit)
            if failed:
                await self._scan(found, [f"http://{n}/" for n in failed], revisit)
            await found.settle()

    async def _scan(self, found: Discovery, urls: list[str], revisit: dict[str, list[str]]) -> list[str]:
        """Scan and record. Returns hosts that did not answer."""
        names: set[str] = set()

        def observe(target: str, resp: httpx.Response) -> None:
            host = found.hosts[urlsplit(target).hostname]
            if not host.web:
                host.web = describe_page(target, resp)
                provider = providers.identify(host.cname)
                body = H.body_text(resp, 200_000)
                proof = next((g for g in provider.gone if g in body), None) if provider else None
                if proof:
                    host.web["unclaimed"] = proof
            landed = str(resp.request.url)
            if H.is_html(resp) and urlsplit(landed).hostname == host.name:
                seen = {h for h in outside_hosts(landed, H.body_text(resp)) if not f".{h}".endswith(f".{self.domain}")}
                host.web["scripts"] = sorted(seen | set(host.web.get("scripts", [])))
            headers = " ".join(v for _, v in resp.headers.multi_items())
            names.update(extract(headers + " " + H.body_text(resp), self.domain))

        targets = [u for u in urls if self.scope.allows(u)]
        checks = select(None)
        engine = Engine(
            self.scope, self.audit, checks=checks, concurrency=self.opt.concurrency,
            rate_per_sec=self.opt.rate, cve_enabled=self.opt.cve, pages=self.opt.pages,
            look_only={n for n, h in found.hosts.items() if h.provider_kind == "saas"},
            revisit=revisit, observer=observe, rate_per_host=True, transport=self.transport,
            siblings={n for n, h in found.hosts.items() if h.state == "live"},
        )
        result = await engine.scan(targets)
        self.sites.findings += result.findings
        self.sites.completed |= result.completed
        failed = []
        for error in result.errors:
            host = urlsplit(error["url"]).hostname
            if "check" in error or urlsplit(error["url"]).path not in ("", "/"):
                continue
            left_domain = error["error"].startswith("out_of_scope")
            if left_domain or not found.hosts[host].web:
                self.sites.unreachable[host] = error["error"]
            if not left_domain:
                failed.append(host)
        for url in targets:
            host = urlsplit(url).hostname
            if found.hosts[host].web and self.sites.unreachable.get(host, "").startswith("fetch_failed"):
                del self.sites.unreachable[host]  # HTTPS failed, plain HTTP answered
        for check in checks:
            for listed in getattr(check, "certificate_names", {}).values():
                names.update(listed)
        found.add(names, "your-sites")
        return sorted(set(failed))

    def _judge_sites(self, found: Discovery, v: posture.Verdict) -> None:
        for host in found.hosts.values():
            if not host.web:
                continue
            v.checked(host.name, "subdomain-takeover")
            v.checked(host.name, "test-site")
            proof = host.web.pop("unclaimed", None)
            if proof:
                v.add("subdomain-takeover", host.name, "high", "Subdomain can be claimed by someone else",
                      f"{host.name} points to {host.cname[-1]} and {host.provider} answers: \"{proof}\"",
                      f"Delete the DNS record, or set the site up again on {host.provider}.")
            if (_TEST_NAME.search(host.name[:-len(self.domain)] or "-") and host.web["status"] == 200 and not host.web["login"]
                    and not host.web["redirects_to"] and not proof):
                v.add("test-site", host.name, "low", "Test site is open to the public",
                      f"{host.web['url']} returned HTTP 200 with no login"
                      + (f", titled \"{host.web['title']}\"." if host.web["title"] else "."),
                      "Put it behind a password or VPN, or take it down.", confidence="tentative")

    # ---- results ----

    def _rechecked(self, found: Discovery, ran: set[tuple[str, str]]):
        def decide(f: dict) -> bool:
            check, url = f["check_id"], f["url"]
            name = urlsplit(url).hostname or ""
            if check == "lookalike-domain":
                return self._lookalikes_run  # if we rescanned, an absent one is genuinely gone
            if check in ("bbot", "nuclei"):
                return bool(self.opt.bbot_files if check == "bbot" else self.opt.nuclei_files)
            host: Host | None = found.hosts.get(name)
            if host is None or host.state in ("gone", "no-address"):
                return True  # the thing it was about is not there any more
            if check in REGISTRY or check == "cve-known":
                if host.state == "dangling":
                    return True
                check = "info-disclosure" if check == "cve-known" else check
                where = normalize_url(url) if REGISTRY[check].per_page else name
                return (where, check) in self.sites.completed
            if "seen_on" in f:
                # Judged from records about an address. A rotated address proves nothing
                # about the one the finding came from; a move to another network does.
                old, new = f["seen_on"], host.to_dict()
                if not snapshot.same_address(old, new) and old["networks"] == new["networks"]:
                    return False
            return (name, check) in ran
        return decide

    def _assemble(self, started, previous, proven, found: Discovery, facts: DomainFacts,
                  verdict: posture.Verdict, findings: list[Finding]) -> dict:
        now = datetime.now(timezone.utc)
        current = [{**f.to_dict(), "key": f.key} for f in findings]
        for f in current:
            if f["check_id"] in ("exposed-service", "host-cve"):
                host = found.hosts[urlsplit(f["url"]).hostname]
                f["seen_on"] = {"ips": host.ips, "networks": host.networks}
        merged, fixed = snapshot.merge_findings(
            (previous or {}).get("findings", []) + (previous or {}).get("accepted", []), current,
            self._rechecked(found, verdict.ran), now)
        rank = {s: i for i, s in enumerate(SEVERITIES)}
        merged, lived_with = accepted.split(merged, self.opt.accepted)
        merged.sort(key=lambda f: (-rank[f["severity"]], f["confidence"] != "firm", f["title"], f["url"]))

        def listed(answer, pick=lambda r: True):
            return sorted(r for r in answer.records if pick(r)) if answer.known else None

        doc = {
            "schema": snapshot.SCHEMA, "tool": "crowsnest", "version": __version__,
            "domain": self.domain, "started": started.isoformat(), "finished": now.isoformat(),
            "verified": proven, "sites_checked": bool(proven and self.opt.site_checks),
            "hosts": {n: h.to_dict() for n, h in sorted(found.hosts.items())},
            "records": {
                "ns": listed(facts.ns), "mx": listed(facts.mx),
                "spf": listed(facts.txt, lambda r: r.lower().startswith("v=spf1")),
                "dmarc": listed(facts.dmarc),
            },
            "findings": merged,
            "accepted": lived_with,
            "script_hosts": snapshot.remember_scripts(previous, found.hosts),
            "sources": [{"name": r.name, "ok": r.ok, "count": len(r.names), "error": r.error}
                        for r in found.source_results],
            "unreachable": dict(sorted(self.sites.unreachable.items())),
            "truncated": found.truncated,
            "known_exploited": sorted(self._exploited),
            "certs": self._certs,
            "cert_watch": self.opt.cert_watch,
            "certs_ok": self._certs_ok,
            "lookalikes_checked": self._lookalikes_run,
            "email": {
                "mta_sts": listed(facts.mta_sts) if facts.mta_sts else None,
                "tls_rpt": listed(facts.tls_rpt) if facts.tls_rpt else None,
                "dkim_selectors": facts.dkim_selectors,
            },
            "previous": (previous or {}).get("finished"),
        }
        doc["changes"] = snapshot.compare(previous, doc, fixed) if previous else []
        if self.store:
            doc["saved_to"] = str(self.store.save(doc, now))
        return doc


def default_audit(store: snapshot.Store) -> Path:
    return store.dir / "audit.jsonl"
