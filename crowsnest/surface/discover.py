"""Find every host a domain has, from public records.

New names feed back into the queue: a certificate names a host, that host is an
alias of another, whose address has a reverse record naming a third. The queue
only accepts names inside the domain, each once, up to `max_hosts`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
from dataclasses import asdict, dataclass, field

import httpx

from . import providers, sources
from .dns import Answer, Resolver
from .names import clean, extract, in_domain, is_public_ip, parents

# Selectors mail providers use by default, so an existing DKIM key can be found without
# guessing the custom ones. Absence across all of these is a hint, not proof.
COMMON_DKIM = ("default", "google", "selector1", "selector2", "s1", "s2", "k1", "k2", "mail",
               "dkim", "mandrill", "mxvault", "zoho", "zmail", "smtp", "mta", "email", "fm1",
               "protonmail", "scph0", "turbo-smtp", "sendgrid")


def _is_dkim(records: list[str]) -> bool:
    import re as _re
    return any(_re.search(r"(?:^|;)\s*(?:v=DKIM1|k=[a-z]|p=[A-Za-z0-9+/])", r) for r in records)


SRV_NAMES = ("_autodiscover._tcp", "_sip._tls", "_sipfederationtls._tcp", "_submission._tcp",
             "_submissions._tcp", "_imaps._tcp", "_caldavs._tcp", "_carddavs._tcp",
             "_matrix._tcp", "_xmpp-client._tcp", "_minecraft._tcp")

COMMON = (
    "www mail webmail smtp imap pop mx ns1 ns2 ftp sftp vpn remote portal login sso auth id accounts "
    "admin panel dashboard console manage cpanel api api2 graphql gateway app apps mobile m web "
    "dev develop development staging stage stg test testing qa uat demo sandbox beta preview preprod "
    "old legacy backup new v2 cdn static assets img images media files uploads download docs help "
    "support status blog news shop store checkout pay billing crm erp hr intranet internal wiki git "
    "gitlab jenkins ci jira confluence grafana kibana prometheus monitor metrics sentry logs db mysql "
    "postgres redis phpmyadmin adminer autodiscover autoconfig calendar chat meet events jobs careers "
    "partners client clients customer learn academy lms go link links s"
).split()
_ENVIRONMENTS = ("dev", "staging", "stage", "test", "uat", "qa", "beta", "demo", "prod")
MAX_GUESSES = 600


@dataclass
class Host:
    name: str
    sources: set[str] = field(default_factory=set)
    # live | dangling (alias to a name that is gone) | no-address | gone | unknown
    state: str = "unknown"
    ips: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)  # e.g. "AS13335 CLOUDFLARENET, US"
    cname: list[str] = field(default_factory=list)
    provider: str = ""
    provider_kind: str = ""
    wildcard: bool = False
    ports: list[int] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    shared: bool = False           # the address also serves other people's domains
    ports_known: bool = False
    web: dict = field(default_factory=dict)  # filled in by the site scan

    @property
    def private(self) -> bool:
        return bool(self.ips) and any(not is_public_ip(ip) for ip in self.ips)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sources"] = sorted(self.sources)
        return d


@dataclass
class Spf:
    records: list[str] = field(default_factory=list)
    known: bool = False
    lookups: int = 0
    missing: list[str] = field(default_factory=list)
    policy: str = ""  # the qualifier on `all`: + ? ~ - or "" when there is none


@dataclass
class DomainFacts:
    domain: str
    mx: Answer
    ns: Answer
    txt: Answer
    dmarc: Answer
    caa: Answer
    ds: Answer
    spf: Spf
    rdap: dict | None = None
    missing_mx: list[str] = field(default_factory=list)
    missing_ns: list[str] = field(default_factory=list)
    servers_known: bool = True  # every mail and name server lookup got an answer
    mta_sts: Answer | None = None
    tls_rpt: Answer | None = None
    dkim_selectors: list[str] = field(default_factory=list)
    dkim_known: bool = False  # at least one selector lookup got a clear answer


def spf_records(txt: list[str]) -> list[str]:
    return [t for t in txt if re.match(r"v=spf1(\s|$)", t, re.IGNORECASE)]


async def walk_spf(resolver: Resolver, domain: str) -> Spf:
    """Follow includes and count DNS lookups the way a receiving mail server does."""
    top = await resolver.query(domain, "TXT")
    spf = Spf(records=spf_records(top.records), known=top.known)
    if len(spf.records) != 1:
        return spf
    match = re.search(r"(?:^|\s)([+?~-]?)all(?:\s|$)", spf.records[0], re.IGNORECASE)
    spf.policy = (match.group(1) or "+") if match else ""
    queue, seen = [spf.records[0]], {domain}
    while queue and spf.lookups <= 30:
        for term in queue.pop(0).split()[1:]:
            term = term.lstrip("+?~-").lower()
            name, _, value = term.partition(":")
            if term.startswith("redirect="):
                name, value = "redirect", term.split("=", 1)[1]
            base = name.split("/")[0]
            if base not in ("include", "redirect", "a", "mx", "ptr", "exists"):
                continue
            spf.lookups += 1
            target = clean(value.split("/")[0]) if value else None
            if base not in ("include", "redirect") or not target or "%" in value or target in seen:
                continue
            seen.add(target)
            answer = await resolver.query(target, "TXT")
            if answer.nxdomain:
                spf.missing.append(target)
            spf.known = spf.known and answer.known
            queue.extend(spf_records(answer.records)[:1])
    return spf


async def fetch_rdap(client: httpx.AsyncClient, domain: str) -> dict | None:
    """Registration data: expiry date and transfer lock. Not every registry offers it."""
    for name in [domain, *[p for p in parents(domain, "") if "." in p]]:
        try:
            resp = await client.get(f"https://rdap.org/domain/{name}", timeout=15,
                                    follow_redirects=True)
            if resp.status_code != 200:
                continue
            doc = resp.json()
            expiry = next((e.get("eventDate") for e in doc.get("events") or []
                           if e.get("eventAction") == "expiration"), None)
            return {"name": name, "expires": expiry,
                    "status": [str(s).lower() for s in doc.get("status") or []]}
        except (httpx.HTTPError, ValueError, AttributeError, TypeError):
            return None
    return None


class Discovery:
    def __init__(self, client: httpx.AsyncClient, resolver: Resolver, domain: str,
                 max_hosts: int = 1000, max_rounds: int = 8):
        self.client, self.dns, self.domain = client, resolver, domain
        self.max_hosts, self.max_rounds = max_hosts, max_rounds
        self.hosts: dict[str, Host] = {}
        self.source_results: list[sources.SourceResult] = []
        self.truncated = False
        self.wildcards: dict[str, set[str]] = {}
        self._pending: list[str] = []
        self._ips_done: set[str] = set()
        self._ip_info: dict[str, dict | None] = {}

    def add(self, names, source: str) -> int:
        """Queue names. Returns how many were new."""
        new = 0
        for raw in sorted(names):
            name = clean(raw)
            if not name or not in_domain(name, self.domain):
                continue
            if name in self.hosts:
                self.hosts[name].sources.add(source)
                continue
            if any(label.startswith("_") for label in name.split(".")):
                continue  # service labels are records, not hosts
            if len(self.hosts) >= self.max_hosts:
                self.truncated = True
                continue
            self.hosts[name] = Host(name, {source})
            self._pending.append(name)
            new += 1
        return new

    async def from_sources(self, only: list[str] | None = None) -> None:
        self.source_results = await sources.query_all(self.client, self.domain, only)
        for result in self.source_results:
            self.add(result.names, result.name)

    async def settle(self) -> None:
        """Resolve everything queued, and whatever that turns up, until it runs dry."""
        for _ in range(self.max_rounds):
            batch, self._pending = self._pending, []
            if not batch:
                return
            await asyncio.gather(*(self._resolve(self.hosts[n]) for n in batch))
            ips = {ip for n in batch for ip in self.hosts[n].ips if is_public_ip(ip)} - self._ips_done
            self._ips_done |= ips
            await asyncio.gather(*(self._reverse(ip) for ip in sorted(ips)))
            await asyncio.gather(*(self._networks(self.hosts[n]) for n in batch))
        self.truncated = self.truncated or bool(self._pending)

    async def _resolve(self, host: Host) -> None:
        v4, v6 = await asyncio.gather(self.dns.query(host.name, "A"), self.dns.query(host.name, "AAAA"))
        host.cname = v4.chain or v6.chain
        host.ips = v4.records + v6.records
        if host.ips:
            host.state = "live"
        elif not v4.known:
            host.state = "unknown"
        elif v4.nxdomain:
            host.state = "dangling" if host.cname else "gone"
        else:
            host.state = "no-address" if v6.known else "unknown"
        provider = providers.identify(host.cname)
        if provider:
            host.provider, host.provider_kind = provider.name, provider.kind
        self.add(host.cname, "dns-alias")

    async def _reverse(self, ip: str) -> None:
        self.add(await self.dns.reverse(ip), "reverse-dns")

    async def _networks(self, host: Host) -> None:
        """Which networks the addresses belong to, from Team Cymru's DNS service.

        CDNs hand out different addresses on every lookup, so the network is what
        tells a real move apart from ordinary rotation."""
        numbers: set[str] = set()
        for ip in host.ips:
            if not is_public_ip(ip):
                continue
            addr = ipaddress.ip_address(ip)
            zone = "origin.asn.cymru.com" if addr.version == 4 else "origin6.asn.cymru.com"
            reverse = addr.reverse_pointer.rsplit(".", 2)[0]
            answer = await self.dns.query(f"{reverse}.{zone}", "TXT")
            for record in answer.records[:1]:
                numbers.update(n for n in record.split("|")[0].split() if n.isdigit())
        names = []
        for number in sorted(numbers, key=int):
            answer = await self.dns.query(f"AS{number}.asn.cymru.com", "TXT")
            label = answer.records[0].rsplit("|", 1)[-1].strip() if answer.records else ""
            names.append(f"AS{number} {label}".strip()[:80])
        host.networks = names

    async def find_wildcards(self) -> None:
        """Learn which parents answer for any name at all, so guesses mean something."""
        candidates = {self.domain}
        for name in self.hosts:
            candidates.update(p for p in parents(name, self.domain))
        todo = sorted(candidates - set(self.wildcards))[:200]

        async def probe(parent: str) -> None:
            answer = await self.dns.query(f"cw-{secrets.token_hex(6)}.{parent}", "A")
            # Not knowing counts as a wildcard: it only makes guessing more careful.
            self.wildcards[parent] = (set(answer.records) | set(answer.chain)) if answer.known else {"?"}

        await asyncio.gather(*(probe(p) for p in todo))
        for host in self.hosts.values():
            parent = host.name.split(".", 1)[1]
            seen = self.wildcards.get(parent)
            host.wildcard = bool(seen) and bool((set(host.ips) | set(host.cname)) & seen)

    def guesses(self) -> list[str]:
        """Everyday names, plus variations on the names this domain already uses."""
        out = [f"{label}.{self.domain}" for label in COMMON]
        envs = "|".join(_ENVIRONMENTS)
        for name in sorted(self.hosts):
            if name == self.domain:
                continue
            label, rest = name.split(".", 1)
            swapped = re.sub(rf"(?<![a-z])({envs})(?![a-z])", "{}", label, count=1)
            for env in _ENVIRONMENTS:
                out.append(f"{swapped.replace('{}', env)}.{rest}" if "{}" in swapped
                           else f"{label}-{env}.{rest}")
        usable = [n for n in dict.fromkeys(out)
                  if n not in self.hosts and self.wildcards.get(n.split(".", 1)[1]) == set()]
        return usable[:MAX_GUESSES]

    async def try_common_names(self) -> int:
        """Ask public DNS whether everyday names exist. Only offered for verified domains."""
        await self.find_wildcards()
        names = self.guesses()
        answers = await asyncio.gather(*(self.dns.query(n, "A") for n in names))
        return self.add({a.name for a in answers if a.records or a.chain}, "common-names")

    async def facts(self) -> DomainFacts:
        """Domain-wide records. MX, SRV and similar also name more hosts."""
        d, q = self.domain, self.dns.query
        mx, ns, txt, dmarc, caa, ds = await asyncio.gather(
            q(d, "MX"), q(d, "NS"), q(d, "TXT"), q(f"_dmarc.{d}", "TXT"), q(d, "CAA"), q(d, "DS"))
        for parent in parents(d, ""):
            # A subdomain inherits these from its parents.
            if "." not in parent:
                break
            if dmarc.known and not dmarc.records:
                dmarc = await q(f"_dmarc.{parent}", "TXT")
            if caa.known and not caa.records:
                caa = await q(parent, "CAA")
        srv = await asyncio.gather(*(q(f"{s}.{d}", "SRV") for s in SRV_NAMES))
        mx_hosts = [r.split()[-1] for r in mx.records if r.split() and r.split()[-1] not in ("", "0")]
        self.add(mx_hosts, "mail-records")
        self.add(ns.records, "name-servers")
        self.add([r.split()[-1] for a in srv for r in a.records if r.split()], "service-records")
        for text in txt.records + dmarc.records:
            self.add(extract(text, d), "text-records")

        unknown: list[str] = []

        async def missing(names: list[str]) -> list[str]:
            valid = [n for n in names if clean(n)]
            found = await asyncio.gather(*(q(n, "A") for n in valid))
            unknown.extend(n for n, a in zip(valid, found) if not a.known)
            return [n for n, a in zip(valid, found) if a.nxdomain]

        mta_sts, tls_rpt = await asyncio.gather(q(f"_mta-sts.{d}", "TXT"), q(f"_smtp._tls.{d}", "TXT"))
        dkim = await asyncio.gather(*(q(f"{s}._domainkey.{d}", "TXT") for s in COMMON_DKIM))
        dkim_sel = [s for s, a in zip(COMMON_DKIM, dkim) if _is_dkim(a.records)]
        spf, rdap, missing_mx, missing_ns = await asyncio.gather(
            walk_spf(self.dns, d), fetch_rdap(self.client, d), missing(mx_hosts), missing(ns.records))
        return DomainFacts(d, mx, ns, txt, dmarc, caa, ds, spf, rdap, missing_mx, missing_ns,
                           not unknown, mta_sts=mta_sts, tls_rpt=tls_rpt, dkim_selectors=dkim_sel,
                           dkim_known=any(a.known for a in dkim))

    async def exposure(self) -> None:
        """Open ports already on record at Shodan's free InternetDB. No port is touched."""
        async def lookup(ip: str) -> None:
            try:
                resp = await self.client.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
                self._ip_info[ip] = (resp.json() if resp.status_code == 200
                                     else {} if resp.status_code == 404 else None)
            except (httpx.HTTPError, ValueError):
                self._ip_info[ip] = None

        mine = [h for h in self.hosts.values() if h.state == "live" and h.provider_kind not in ("cdn", "saas")]
        ips = {ip for h in mine for ip in h.ips if is_public_ip(ip)} - set(self._ip_info)
        for chunk in _chunks(sorted(ips), 8):
            await asyncio.gather(*(lookup(ip) for ip in chunk))
        for host in mine:
            infos = [self._ip_info.get(ip) for ip in host.ips if is_public_ip(ip)]
            host.ports_known = bool(infos) and all(isinstance(i, dict) for i in infos)
            ports, cves = set(), set()
            for info in infos:
                if not isinstance(info, dict):
                    continue
                ports |= {p for p in info.get("ports") or [] if isinstance(p, int)}
                cves |= {str(v) for v in info.get("vulns") or [] if re.match(r"CVE-\d{4}-\d+$", str(v))}
                names = [n for n in map(clean, info.get("hostnames") or []) if n]
                self.add(names, "shodan-internetdb")
                host.shared |= any(not in_domain(n, self.domain) for n in names)
            host.ports, host.cves = sorted(ports), sorted(cves, reverse=True)


def _chunks(items: list, size: int):
    return (items[i:i + size] for i in range(0, len(items), size))
