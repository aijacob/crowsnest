"""Judge what the public records say. Pure functions: facts in, findings out.

Each verdict also says which checks actually ran. A lookup that failed produces no
finding and is not marked as run, so a DNS hiccup can never make a problem look
fixed or invent a new one.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..findings import Finding
from .discover import DomainFacts, Host

# port -> (service, severity)
RISKY_PORTS = {
    21: ("FTP", "low"), 23: ("Telnet", "high"), 445: ("Windows file sharing", "high"),
    1433: ("SQL Server", "medium"), 2375: ("Docker API", "high"), 2379: ("etcd", "high"),
    3306: ("MySQL", "medium"), 3389: ("Remote Desktop", "high"), 5432: ("PostgreSQL", "medium"),
    5900: ("VNC", "high"), 5984: ("CouchDB", "high"), 6379: ("Redis", "high"),
    9200: ("Elasticsearch", "high"), 10250: ("Kubernetes kubelet", "high"),
    11211: ("Memcached", "high"), 27017: ("MongoDB", "high"),
}


class Verdict:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.ran: set[tuple[str, str]] = set()  # (host, check_id)

    def checked(self, name: str, check_id: str) -> None:
        self.ran.add((name, check_id))

    def add(self, check_id: str, name: str, severity: str, title: str, evidence: str,
            remediation: str, key: str = "", confidence: str = "firm") -> None:
        self.findings.append(Finding(check_id=check_id, title=title, severity=severity,
                                     url=f"dns://{name}/", evidence=evidence, remediation=remediation,
                                     confidence=confidence, key=key or check_id))


def _spf(facts: DomainFacts, v: Verdict) -> None:
    spf, d = facts.spf, facts.domain
    if not (spf.known and facts.mx.known):
        return
    v.checked(d, "spf")
    sends = any(r.split()[-1] not in ("", "0") for r in facts.mx.records if r.split())
    if not spf.records:
        v.add("spf", d, "medium" if sends else "low", "No SPF record",
              f"No TXT record on {d} starts with v=spf1.",
              "Publish an SPF record listing the services that send your mail."
              if sends else 'This domain takes no mail, so publish "v=spf1 -all".', "missing")
        return
    if len(spf.records) > 1:
        v.add("spf", d, "medium", "More than one SPF record",
              f"{len(spf.records)} TXT records on {d} start with v=spf1. Receivers treat that as an "
              "error and ignore all of them.", "Merge them into a single record.", "multiple")
        return
    record = spf.records[0]
    if spf.policy == "+":
        v.add("spf", d, "high", "SPF lets anyone send as you", f"{d} publishes: {record}",
              "Change +all to ~all, then -all once your senders are all listed.", "allow-all")
    elif spf.policy in ("", "?") and "redirect=" not in record.lower():
        v.add("spf", d, "low", "SPF has no effect on unknown senders", f"{d} publishes: {record}",
              "End the record with ~all or -all.", "neutral")
    if spf.lookups > 10:
        v.add("spf", d, "medium", "SPF needs too many lookups",
              f"Checking {d} takes {spf.lookups} DNS lookups. Receivers stop at 10 and fail the check.",
              "Remove services you no longer use, or replace includes with IP ranges.", "lookups")
    for name in spf.missing:
        v.add("spf", d, "medium", "SPF trusts a domain that does not exist",
              f"{d} includes {name}, and both DNS resolvers say that name does not exist.",
              f"Remove include:{name}. If its domain can be registered, whoever buys it can send as you.",
              f"missing:{name}")


def _dmarc(facts: DomainFacts, v: Verdict) -> None:
    if not facts.dmarc.known:
        return
    d = facts.domain
    v.checked(d, "dmarc")
    records = [r for r in facts.dmarc.records if r.strip().lower().startswith("v=dmarc1")]
    if not records:
        v.add("dmarc", d, "medium", "No DMARC record", f"No DMARC policy found at _dmarc.{d}.",
              f'Add a TXT record at _dmarc.{d}: "v=DMARC1; p=none; rua=mailto:you@{d}". '
              "Read the reports, then move to p=quarantine.", "missing")
        return
    tags = {}
    for part in records[0].split(";"):
        k, _, val = part.partition("=")
        tags[k.strip().lower()] = val.strip()
    policy = tags.get("p", "").lower()
    if policy not in ("quarantine", "reject"):
        v.add("dmarc", d, "low", "DMARC only watches", f"The policy is p={policy or '(missing)'}: {records[0]}",
              "Once the reports show your real mail passing, move to p=quarantine, then p=reject.", "policy")


def _takes_mail(facts: DomainFacts) -> bool:
    return facts.mx.known and any(r.split()[-1] not in ("", "0") for r in facts.mx.records if r.split())


def _email_hygiene(facts: DomainFacts, v: Verdict) -> None:
    """Delivery and anti-spoofing protections that sit alongside SPF and DMARC. These
    only matter for a domain that actually sends or receives mail."""
    d = facts.domain
    if not _takes_mail(facts):
        return
    if facts.mta_sts and facts.mta_sts.known:
        v.checked(d, "mta-sts")
        if not any(r.lower().startswith("v=stsv1") for r in facts.mta_sts.records):
            v.add("mta-sts", d, "low", "No MTA-STS policy",
                  f"{d} receives mail but publishes no MTA-STS record at _mta-sts.{d}.",
                  "Publish an MTA-STS policy in enforce mode, so senders refuse to deliver your mail over "
                  "an unencrypted or tampered connection.", "missing")
    if facts.tls_rpt and facts.tls_rpt.known:
        v.checked(d, "tls-rpt")
        if not any(r.lower().startswith("v=tlsrptv1") for r in facts.tls_rpt.records):
            v.add("tls-rpt", d, "info", "No TLS reporting for mail",
                  f"{d} has no TLS-RPT record at _smtp._tls.{d}.",
                  "Add a TLS-RPT record so you are told when other servers fail to deliver your mail "
                  "securely.", "missing")
    if facts.dkim_known:
        v.checked(d, "dkim")
        if not facts.dkim_selectors:
            v.add("dkim", d, "low", "No DKIM signature found",
                  f"{d} sends mail but none of the common DKIM selectors resolve. If you sign with a "
                  "custom selector, this is a false alarm.",
                  "Turn on DKIM signing with your mail provider and publish the key it gives you.",
                  "missing", "tentative")


def _registration(facts: DomainFacts, v: Verdict, now: datetime) -> None:
    rdap = facts.rdap
    if not rdap:
        return
    name = rdap["name"]
    try:
        expires = datetime.fromisoformat(str(rdap.get("expires")).replace("Z", "+00:00"))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
    except ValueError:
        expires = None
    if expires:
        v.checked(facts.domain, "domain-expiry")
        days = (expires - now).days
        if days <= 30:
            v.add("domain-expiry", facts.domain, "high" if days <= 14 else "medium",
                  "Domain registration ends soon" if days >= 0 else "Domain registration has lapsed",
                  f"The registry lists {name} as expiring on {expires.date()} ({days} days).",
                  "Renew it now and turn on auto-renew at your registrar.", "expiry")
    if rdap.get("status"):
        v.checked(facts.domain, "transfer-lock")
        if not any("transfer prohibited" in s for s in rdap["status"]):
            v.add("transfer-lock", facts.domain, "low", "Domain is not locked against transfer",
                  f"Registry status for {name}: {', '.join(rdap['status'])}.",
                  "Turn on the transfer lock at your registrar.")


def _dns_hygiene(facts: DomainFacts, v: Verdict) -> None:
    d = facts.domain
    if facts.ds.known:
        v.checked(d, "dnssec")
        if not facts.ds.records:
            v.add("dnssec", d, "info", "DNSSEC is off", f"{d} has no DS record.",
                  "Turn on DNSSEC if your DNS host and registrar both support it.")
    if facts.caa.known:
        v.checked(d, "caa")
        if not facts.caa.records:
            v.add("caa", d, "info", "Any certificate authority may issue for you",
                  f"{d} has no CAA record.",
                  f'Add a CAA record naming the authority you use, e.g. 0 issue "letsencrypt.org".')
    if facts.ns.known and facts.ns.records:
        v.checked(d, "dns-redundancy")
        servers = sorted({r.rstrip(".").lower() for r in facts.ns.records})
        if len(servers) == 1:
            v.add("dns-redundancy", d, "low", "Only one name server",
                  f"{d} lists {servers[0]} and nothing else.",
                  "Use at least two name servers on different networks. When this one is down, your site and mail "
                  "cannot be found, however well they run.", "single")
    if facts.mx.known and facts.ns.known and facts.servers_known:
        v.checked(d, "dangling-dns")
    for name in facts.missing_ns:
        v.add("dangling-dns", d, "high", "A name server does not exist",
              f"{d} lists {name} as a name server, and both DNS resolvers say that name does not exist.",
              "Remove it at your registrar. If its domain can be registered, the buyer controls your DNS.",
              f"ns:{name}")
    for name in facts.missing_mx:
        v.add("dangling-dns", d, "medium", "A mail server does not exist",
              f"{d} lists {name} for mail, and both DNS resolvers say that name does not exist.",
              "Remove the MX record. Mail sent to it is lost, or read by whoever registers the name.",
              f"mx:{name}")


_CDN_NETWORK = re.compile(r"CLOUDFLARENET|FASTLY|AKAMAI|INCAPSULA|SUCURI|BUNNY|CDN77|AS13335\b", re.IGNORECASE)
# Names that people give to the machine behind the CDN.
_BEHIND = re.compile(r"^(?:origin|direct|backend|server\d*|real|realip|cpanel|whm|plesk|ftp|ssh|vps\d*)(?:[-.]|$)")


def _origin(hosts: list[Host], domain: str, v: Verdict) -> None:
    """A CDN stops floods and filters attacks only while nobody knows the address behind it."""
    def fronted(h: Host) -> bool:
        return h.provider_kind == "cdn" or any(_CDN_NETWORK.search(n) for n in h.networks)

    front = next((h for h in hosts if h.name in (domain, f"www.{domain}") and h.state == "live" and fronted(h)), None)
    if not front:
        return
    v.checked(domain, "origin-exposed")
    shown = [h for h in hosts if h.state == "live" and h.ips and h.networks and not fronted(h) and not h.private
             and not h.shared and h.provider_kind != "saas" and _BEHIND.match(h.name.removesuffix("." + domain))]
    if shown:
        names = ", ".join(h.name for h in shown[:4]) + (f" and {len(shown) - 4} more" if len(shown) > 4 else "")
        v.add("origin-exposed", domain, "low", "The server behind your CDN may be easy to find",
              f"{front.name} is behind a CDN, and {names} point straight at a server.",
              "Remove names that are not needed, and let the server's firewall accept web traffic only from the CDN. "
              "Otherwise its filters and its protection against floods can be walked around.", "origin", "tentative")


def _hosts(hosts: list[Host], domain: str, v: Verdict, exploited: frozenset[str] = frozenset()) -> None:
    for h in hosts:
        if h.state != "unknown":
            if h.name != domain:  # the domain itself also depends on its mail and name servers
                v.checked(h.name, "dangling-dns")
            v.checked(h.name, "private-address")
        if h.state == "dangling":
            target = h.cname[-1]
            inside = target == domain or target.endswith("." + domain)
            who = f" on {h.provider}" if h.provider else ""
            v.add("dangling-dns", h.name, "low" if inside else "high",
                  "Subdomain points at something that no longer exists",
                  f"{h.name} is an alias for {target}{who}, and both DNS resolvers say that name does "
                  "not exist.",
                  "Delete the CNAME record." if inside else
                  "Delete the CNAME record. Until then, someone may be able to claim that name and "
                  "publish their own site on your subdomain.", "cname")
        if h.private:
            v.add("private-address", h.name, "low", "Internal address in public DNS",
                  f"{h.name} resolves to {', '.join(h.ips[:4])}.",
                  "Move the record to internal DNS so it doesn't describe your network to everyone.")
        if not h.ports_known:
            continue
        v.checked(h.name, "exposed-service")
        v.checked(h.name, "host-cve")
        note = (" This address also serves other people's domains, so the service may belong to your "
                "hosting company.") if h.shared else ""
        for port in h.ports:
            if port not in RISKY_PORTS:
                continue
            service, severity = RISKY_PORTS[port]
            v.add("exposed-service", h.name, "info" if h.shared else severity,
                  f"{service} reachable from the internet",
                  f"Shodan InternetDB lists port {port} open on {', '.join(h.ips[:3])}.{note}",
                  f"Allow port {port} only from addresses that need it, or put it behind a VPN.",
                  f"port:{port}", "tentative")
        if h.cves:
            used = [c for c in h.cves if c in exploited]
            listed = used + [c for c in h.cves if c not in exploited]
            more = f" and {len(listed) - 8} more" if len(listed) > 8 else ""
            attacked = (f" Attackers are known to use {', '.join(used[:5])}"
                        f"{f' and {len(used) - 5} more' if len(used) > 5 else ''} (CISA's list), so check "
                        f"{'those' if len(used) > 1 else 'that one'} first.") if used else ""
            v.add("host-cve", h.name, "info" if h.shared else "medium" if used else "low",
                  "Software version with a flaw attackers use" if used
                  else "Software version with published vulnerabilities",
                  f"Shodan InternetDB links this address to {', '.join(listed[:8])}{more}, judged by "
                  f"version number only.{attacked}{note}",
                  "Check the installed version. Distributions often patch without changing the number.",
                  "cves", "tentative")


def judge(facts: DomainFacts, hosts: list[Host], now: datetime | None = None,
          exploited: frozenset[str] = frozenset()) -> Verdict:
    v = Verdict()
    _spf(facts, v)
    _dmarc(facts, v)
    _email_hygiene(facts, v)
    _registration(facts, v, now or datetime.now(timezone.utc))
    _dns_hygiene(facts, v)
    _hosts(hosts, facts.domain, v, exploited)
    _origin(hosts, facts.domain, v)
    return v
