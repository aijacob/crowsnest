"""Attack surface discovery and monitoring, end to end against a pretend internet."""

import asyncio
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from crowsnest import cli
from crowsnest.audit import AuditLog
from crowsnest.checks import tls_config
from crowsnest.surface import bbot, certs as certs_mod, nuclei, ownership, providers, sources
from crowsnest.surface.dns import TYPES, Resolver, parse
from crowsnest.surface.names import DomainError, clean, extract, parse_domain
from crowsnest.surface.render import FORMATS, grade, issues, render, to_html, to_markdown, to_terminal
from crowsnest.surface.snapshot import SnapshotError, Store
from crowsnest.surface.watch import Options, Watcher

KEY = "k" * 64
D = "acme.test"
WEB, OTHER = "93.184.216.34", "151.101.1.1"


class World:
    """Answers DNS, public sources and web requests. Records every site contacted."""

    def __init__(self):
        self.dns = {
            (D, "A"): [WEB], (f"www.{D}", "A"): [WEB], (D, "MX"): ["10 mail." + D + "."],
            (f"mail.{D}", "A"): [WEB], (D, "NS"): ["ns1.host.test.", "ns2.host.test."], ("ns1.host.test", "A"): [WEB],
            ("ns2.host.test", "A"): [WEB],
            (D, "TXT"): ["v=spf1 a -all"], (f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject"],
            (D, "CAA"): ['0 issue "letsencrypt.org"'], (D, "DS"): ["1 13 2 AA"],
            (f"_mta-sts.{D}", "TXT"): ["v=STSv1; id=20261201000000Z"],
            (f"_smtp._tls.{D}", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@" + D],
            (f"default._domainkey.{D}", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"],
        }
        self.alias = {}
        self.broken = set()        # names whose lookups fail
        self.certs = [D, f"*.{D}", f"www.{D}"]
        self.down = set()          # source hosts that fail
        self.sites = {}            # host -> {path: (status, headers, body)}
        self.no_https = set()
        self.dead = set()
        self.contacted = []
        self.ct_rows = []
        self.asn = {WEB: "64500", OTHER: "64501"}
        self.ports = {}
        self.exploited = []

    def verify(self, domain=D, key=KEY):
        self.dns[(f"_crowsnest.{domain}", "TXT")] = [ownership.token(domain, key)]

    def issue(self, names, not_before, issuer="Let's Encrypt", serial=None):
        self.ct_rows.append({"name_value": "\n".join(names), "not_before": not_before,
                             "issuer_name": f"C=US, O={issuer}, CN=R3",
                             "serial_number": serial or str(len(self.ct_rows) + 1)})

    def page(self, host, body="<title>Hi</title>", status=200, path="/", **headers):
        self.dns.setdefault((host, "A"), [WEB])
        self.sites.setdefault(host, {})[path] = (status, {"content-type": "text/html", **headers}, body)

    def _names(self):
        return {n for n, _ in self.dns} | set(self.alias)

    def _dns(self, name, rtype):
        name = name.lower().rstrip(".")
        if name in self.broken:
            return {"Status": 2}
        answer, seen = [], name
        while seen in self.alias:
            answer.append({"type": 5, "data": self.alias[seen] + "."})
            seen = self.alias[seen]
        records = self.dns.get((seen, rtype), [])
        if name.endswith("origin.asn.cymru.com"):
            ip = ".".join(reversed(name.split(".")[:4]))
            records = [f"{self.asn.get(ip, '64500')} | {ip}/24 | US | arin | "]
        elif re.match(r"as\d+\.asn\.cymru\.com", name):
            records = [f"{name[2:7]} | US | arin | 2020 | NET{name[2:7]}, US"]
        answer += [{"type": TYPES[rtype], "data": r} for r in records]
        exists = records or any(n == seen or n.endswith("." + seen) for n in self._names())
        return {"Status": 0 if exists else 3, "Answer": answer}

    def __call__(self, request):
        host, q = request.url.host, dict(request.url.params)
        if host in self.down:
            return httpx.Response(503)
        if host in ("cloudflare-dns.com", "dns.google"):
            return httpx.Response(200, json=self._dns(q["name"], q["type"]))
        if host == "crt.sh":
            if "exclude" in q:
                return httpx.Response(200, json=self.ct_rows)
            return httpx.Response(200, json=[{"name_value": "\n".join(self.certs), "common_name": D}])
        if host == "internetdb.shodan.io":
            info = self.ports.get(request.url.path[1:])
            return httpx.Response(200, json=info) if info else httpx.Response(404, json={})
        if host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": c} for c in self.exploited]})
        if not host.endswith(D):
            return httpx.Response(404)
        self.contacted.append(str(request.url))
        if host in self.dead or (request.url.scheme == "https" and host in self.no_https):
            raise httpx.ConnectError("refused")
        status, headers, body = self.sites.get(host, {}).get(request.url.path, (404, {}, "none"))
        return httpx.Response(status, headers=headers, text=body)

    def resolver(self, host, port):
        seen = host
        while seen in self.alias:
            seen = self.alias[seen]
        ips = self.dns.get((seen, "A"))
        if not ips:
            import socket
            raise socket.gaierror()
        return [(2, 1, 6, "", (ip, 0)) for ip in ips]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(tls_config, "_inspect", lambda *a: ("TLSv1.3", None, None))
    monkeypatch.setattr(tls_config, "_old_versions", lambda *a: [])
    monkeypatch.setattr("crowsnest.surface.dns.asyncio.sleep", _instant)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    for source in sources.SOURCES:
        if source.env:
            monkeypatch.delenv(source.env, raising=False)


async def _instant(*a):
    return None


def run(world, store=None, key=KEY, audit=None, **opts):
    opts.setdefault("rate", 0)
    watcher = Watcher(D, Options(**opts), store, audit, transport=httpx.MockTransport(world),
                      scope_resolver=world.resolver)
    return asyncio.run(watcher.run(key))


def found(doc, check_id):
    return [f for f in doc["findings"] if f["check_id"] == check_id]


def texts(doc):
    return " | ".join(c["text"] for c in doc["changes"])


# ---- names ----

@pytest.mark.parametrize("text,expected", [
    ("Example.COM.", "example.com"), ("*.api.example.com", "api.example.com"),
    ("münchen.de", "xn--mnchen-3ya.de"), ("1.2.3.4", None), ("localhost", None), ("a..b.com", None),
    ("-x.com", None), ("a b.com", None), ("x" * 64 + ".com", None), ("evil.com/<script>", None), (None, None)])
def test_clean(text, expected):
    assert clean(text) == expected


def test_parse_domain_accepts_what_people_paste():
    assert parse_domain(" https://User@Shop.Example.com:8443/path?q=1 ") == "shop.example.com"
    with pytest.raises(DomainError):
        parse_domain("not a domain")


def test_extract_stays_inside_the_domain():
    text = r'"https:\/\/api.acme.test\/v1" notacme.test acme.test.evil.com x@mail.acme.test %2Fcdn.acme.test'
    assert extract(text, D) == {"api.acme.test", "mail.acme.test", "cdn.acme.test"}


# ---- DNS ----

def test_dns_parsing_variants():
    assert parse("a.b", "TXT", {"Status": 0, "Answer": [{"type": 16, "data": '"v=spf1 " "-all"'}]}).records == ["v=spf1 -all"]
    caa = parse("a.b", "CAA", {"Status": 0, "Answer": [{"type": 257, "data": r"\# 22 00 05 69 73 73 75 65 6c 65 74 73 65 6e 63 72 79 70 74 2e 6f 72 67"}]})
    assert caa.records == ['0 issue "letsencrypt.org"']
    assert not parse("a.b", "A", {"Status": 2}).known
    assert not parse("a.b", "A", {}).known


def _ask(first, second):
    def handler(request):
        doc = first if request.url.host == "cloudflare-dns.com" else second
        return httpx.Response(200, json=doc) if doc else httpx.Response(500)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await Resolver(c).query("x.acme.test", "A")
    return asyncio.run(go())


def test_missing_name_needs_two_resolvers_to_agree():
    gone, there = {"Status": 3}, {"Status": 0, "Answer": [{"type": 1, "data": WEB}]}
    assert _ask(gone, gone).nxdomain
    assert _ask(gone, there).records == [WEB]
    assert not _ask(gone, None).known
    assert not _ask(None, gone).known
    assert not _ask(None, None).known


def test_provider_matching_needs_a_dot():
    assert providers.identify(["acme.github.io"]).name == "GitHub Pages"
    assert providers.identify(["notgithub.io"]) is None


# ---- sources ----

def test_source_failure_is_reported_and_never_leaks_a_key():
    def handler(request):
        if request.url.host == "api.shodan.io":
            raise httpx.ConnectError(f"failed {request.url}")
        return httpx.Response(500)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await sources.query_all(c, D, ["shodan", "crtsh"], {"SHODAN_API_KEY": "topsecret"})
    results = asyncio.run(go())
    assert not any(r.ok for r in results)
    assert "topsecret" not in repr(results)


def test_sources_with_keys_are_skipped_without_one():
    names = {s.name for s in sources.available(env={})}
    assert "crtsh" in names and "shodan" not in names
    with pytest.raises(ValueError):
        sources.available(["nope"], {})


# ---- ownership ----

def test_nothing_is_contacted_without_proof():
    w = World()
    w.page(D)
    doc = run(w)
    assert w.contacted == [] and not doc["verified"]
    assert "crowsnest verify" in to_terminal(doc)


def test_someone_elses_token_does_not_count():
    w = World()
    w.page(D)
    w.verify(key="z" * 64)
    assert not run(w)["verified"] and w.contacted == []


def test_key_is_private_and_stable(monkeypatch, tmp_path):
    first = ownership.load_key()
    assert ownership.load_key() == first and len(first) == 64
    if __import__("os").name == "posix":
        assert ownership.key_path().stat().st_mode & 0o077 == 0
    monkeypatch.setenv(ownership.ENV_KEY, "short")
    with pytest.raises(ValueError):
        ownership.load_key()


# ---- the full run ----

def _busy_world():
    w = World()
    w.verify()
    w.page(D, f'<title>Acme</title><script src="https://static.{D}/app.js"></script>')
    w.page(f"www.{D}", "<title>Acme</title>")
    w.page(f"static.{D}", f'fetch("https://api-staging.{D}/v1")', path="/app.js", **{"content-type": "text/javascript"})
    w.page(f"api-staging.{D}", "<title>Staging</title>")
    w.page(f"api-staging.{D}", "APP_KEY=abc123\nDB_PASSWORD=hunter2\n", path="/.env", **{"content-type": "text/plain"})
    w.certs += [f"old.{D}", f"docs.{D}", f"shop.{D}", f"vpn.{D}", f"expired.{D}"]
    w.alias[f"old.{D}"] = "acme-old.azurewebsites.net"                     # target does not exist
    w.alias[f"docs.{D}"] = "acme.github.io"
    w.dns[("acme.github.io", "A")] = [OTHER]
    w.sites[f"docs.{D}"] = {"/": (404, {}, "<p>There isn't a GitHub Pages site here.</p>")}
    w.alias[f"shop.{D}"] = "shops.myshopify.com"
    w.dns[("shops.myshopify.com", "A")] = [OTHER]
    w.sites[f"shop.{D}"] = {"/": (200, {"content-type": "text/html"}, "<title>Shop</title>")}
    w.dns[(f"vpn.{D}", "A")] = ["10.0.0.5"]
    return w


def test_full_run_finds_what_matters(tmp_path):
    w = _busy_world()
    audit = AuditLog(tmp_path / "audit.jsonl")
    doc = run(w, audit=audit)
    hosts = doc["hosts"]
    # Found only by reading a script on another host, then checked in the next round.
    assert hosts[f"api-staging.{D}"]["sources"] == ["your-sites"]
    leak = found(doc, "exposed-files")
    assert leak[0]["severity"] == "critical" and "hunter2" not in json.dumps(doc)
    assert [f["url"] for f in found(doc, "dangling-dns")] == [f"dns://old.{D}/"]
    assert [f["url"] for f in found(doc, "subdomain-takeover")] == [f"dns://docs.{D}/"]
    assert [f["url"] for f in found(doc, "test-site")] == [f"dns://api-staging.{D}/"]
    assert [f["url"] for f in found(doc, "private-address")] == [f"dns://vpn.{D}/"]
    assert hosts[f"expired.{D}"]["state"] == "gone"
    assert grade(doc)[0] == "F"
    # Other people's platforms get one page view; internal addresses get nothing.
    assert [u for u in w.contacted if "shop." in u] == [f"https://shop.{D}/"]
    assert not any("vpn." in u for u in w.contacted)
    assert (tmp_path / "audit.jsonl").read_text().count('"event": "request"') >= len(w.contacted) - 5


def test_every_report_format_renders():
    doc = run(_busy_world())
    for fmt in FORMATS:
        assert D in render(doc, fmt)
    assert json.loads(render(doc, "sarif"))["runs"][0]["results"]


def test_http_only_site_is_still_checked():
    w = World()
    w.verify()
    w.page(D)
    w.no_https.add(D)
    doc = run(w)
    assert doc["hosts"][D]["web"]["url"] == f"http://{D}/"
    assert D not in doc["unreachable"]


def test_redirect_to_own_www_is_not_reported_twice():
    w = World()
    w.verify()
    w.sites[D] = {"/": (301, {"location": f"https://www.{D}/"}, "")}
    w.page(f"www.{D}")
    urls = {f["url"] for f in found(run(w), "security-headers")}
    assert urls - {f"https://mail.{D}/"} == {f"https://www.{D}/"}


def test_redirect_off_domain_is_noted_not_followed():
    w = World()
    w.verify()
    w.sites[D] = {"/": (301, {"location": "https://elsewhere.example/"}, "")}
    doc = run(w)
    assert doc["hosts"][D]["web"]["redirects_to"] == "https://elsewhere.example/"
    assert "outside this domain" in to_terminal(doc)


def test_host_limit_holds():
    w = World()
    w.certs += [f"h{i}.{D}" for i in range(50)]
    doc = run(w, max_hosts=10)
    assert len(doc["hosts"]) == 10 and doc["truncated"]


def test_common_names_respect_wildcards():
    w = World()
    w.verify()
    w.dns[(f"staging.{D}", "A")] = [WEB]
    assert f"staging.{D}" in run(w, common_names=True, site_checks=False)["hosts"]
    assert f"staging.{D}" not in run(World(), common_names=True, site_checks=False)["hosts"]  # not verified

    class Wild(World):
        def _dns(self, name, rtype):
            if name.endswith("." + D) and rtype == "A":
                return {"Status": 0, "Answer": [{"type": 1, "data": WEB}]}
            return super()._dns(name, rtype)
    wild = Wild()
    wild.verify()
    assert "common-names" not in {s for h in run(wild, common_names=True, site_checks=False)["hosts"].values()
                                  for s in h["sources"]}


# ---- email and DNS posture ----

@pytest.mark.parametrize("txt,title", [
    ([], "No SPF record"), (["v=spf1 +all"], "SPF lets anyone send as you"),
    (["v=spf1 a", ], "SPF has no effect on unknown senders"),
    (["v=spf1 -all", "v=spf1 ~all"], "More than one SPF record"),
    (["v=spf1 include:gone.example -all"], "SPF trusts a domain that does not exist"),
    (["v=spf1 " + "a " * 11 + "-all"], "SPF needs too many lookups")])
def test_spf(txt, title):
    w = World()
    w.dns[(D, "TXT")] = txt
    assert [f["title"] for f in found(run(w), "spf")] == [title]


def test_good_domain_is_clean():
    doc = run(World())
    assert doc["findings"] == []
    assert grade(doc)[0] == ""  # never graded on public records alone


def test_a_single_name_server():
    w = World()
    w.dns[(D, "NS")] = ["ns1.host.test."]
    assert [f["severity"] for f in found(run(w), "dns-redundancy")] == ["low"]
    assert not found(run(World()), "dns-redundancy")


def test_email_hygiene_reported_only_when_mail_is_configured():
    bare = World()
    for k in (f"_mta-sts.{D}", f"_smtp._tls.{D}", f"default._domainkey.{D}"):
        bare.dns.pop((k, "TXT"), None)
    doc = run(bare)
    ids = {f["check_id"] for f in doc["findings"]}
    assert {"mta-sts", "tls-rpt", "dkim"} <= ids
    # A domain that takes no mail should not be nagged about mail protections.
    nomail = World()
    nomail.dns[(D, "MX")] = []
    for k in (f"_mta-sts.{D}", f"_smtp._tls.{D}", f"default._domainkey.{D}"):
        nomail.dns.pop((k, "TXT"), None)
    assert not {f["check_id"] for f in run(nomail)["findings"]} & {"mta-sts", "tls-rpt", "dkim"}


def test_custom_dkim_selector_is_accepted():
    w = World()
    w.dns.pop((f"default._domainkey.{D}", "TXT"), None)
    w.dns[(f"k1._domainkey.{D}", "TXT")] = ["v=DKIM1; k=rsa; p=AAAB"]
    assert not [f for f in run(w)["findings"] if f["check_id"] == "dkim"]


def test_failed_lookup_is_not_a_missing_record():
    w = World()
    w.broken = {f"_dmarc.{D}", D}
    doc = run(w)
    assert not found(doc, "dmarc") and not found(doc, "spf")


def test_shared_hosting_ports_are_not_blamed_on_the_owner():
    w = World()
    w.ports[WEB] = {"ports": [80, 3306], "hostnames": [f"www.{D}"], "vulns": []}
    assert found(run(w), "exposed-service")[0]["severity"] == "medium"
    w.ports[WEB]["hostnames"].append("someone-else.example")
    assert found(run(w), "exposed-service")[0]["severity"] == "info"


# ---- change tracking ----

def test_baseline_then_changes(tmp_path):
    w, store = _busy_world(), Store(tmp_path, D)
    first = run(w, store)
    assert first["changes"] == [] and first["previous"] is None
    assert run(w, store)["changes"] == []

    del w.sites[f"api-staging.{D}"]["/.env"]
    w.certs.append(f"new.{D}")
    w.page(f"new.{D}")
    w.dns[(f"www.{D}", "A")] = [OTHER]
    w.dns[(D, "NS")] = ["ns1.other.test."]
    w.dns[("ns1.other.test", "A")] = [WEB]
    third = run(w, store)
    said = texts(third)
    assert "Fixed: Environment file is public" in said
    assert f"new.{D} is new" in said
    assert f"www.{D} moved from AS64500" in said
    assert third["changes"][0]["text"].startswith("Name servers changed")


def test_address_rotation_inside_one_network_is_quiet(tmp_path):
    w, store = World(), Store(tmp_path, D)
    run(w, store)
    w.dns[(f"www.{D}", "A")] = ["93.184.216.99"]
    assert run(w, store)["changes"] == []


def test_port_records_follow_the_address(tmp_path):
    """Seen live: a host whose address rotates picks up another address's port records."""
    w, store = World(), Store(tmp_path, D)
    w.dns = {k: v for k, v in w.dns.items() if k[0] not in (f"www.{D}", f"mail.{D}")}
    w.dns[(D, "MX")] = []
    w.certs = [D]
    w.ports = {WEB: {"ports": [443, 3306], "hostnames": []}, "93.184.216.99": {"ports": [80, 8443], "hostnames": []}}
    assert found(run(w, store), "exposed-service")
    w.dns[(D, "A")] = ["93.184.216.99"]
    doc = run(w, store)
    assert doc["changes"] == [] and not found(doc, "exposed-service")[0]["rechecked"]
    assert run(w, store)["changes"] == []  # settled on the new address: still no claim of a fix
    w.ports["93.184.216.99"]["ports"].append(6379)
    said = texts(run(w, store))
    assert "newly shows open port(s) 6379" in said and "New problem: Redis" in said
    w.dns[(D, "A")] = [OTHER]
    assert "Fixed: MySQL" in texts(run(w, store))


def test_outage_does_not_look_like_a_fix(tmp_path):
    w, store = _busy_world(), Store(tmp_path, D)
    run(w, store)
    w.dead = {f"api-staging.{D}"}
    w.down = {"crt.sh"}
    doc = run(w, store)
    assert "Fixed" not in texts(doc) and "no longer resolves" not in texts(doc)
    kept = found(doc, "exposed-files")[0]
    assert kept["rechecked"] is False
    assert "could not be rechecked" in to_terminal(doc)


def test_dns_outage_removes_nothing(tmp_path):
    w, store = _busy_world(), Store(tmp_path, D)
    run(w, store)
    w.down = {"cloudflare-dns.com", "dns.google", "crt.sh"}
    doc = run(w, store)
    assert doc["changes"] == []
    assert len(doc["findings"]) >= 5


def test_removed_host_closes_its_findings(tmp_path):
    w, store = _busy_world(), Store(tmp_path, D)
    run(w, store)
    del w.dns[(f"api-staging.{D}", "A")]
    del w.sites[f"api-staging.{D}"]
    doc = run(w, store)
    assert f"api-staging.{D} no longer resolves" in texts(doc)
    assert not found(doc, "exposed-files")
    assert run(w, store)["changes"] == []


def test_problem_on_unlinked_page_is_revisited(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.verify()
    bad = '<title>x</title><img src="http://plain.example/i.png">'
    w.page(D, '<a href="/about">x</a>')
    w.page(D, bad, path="/about")
    assert found(run(w, store), "mixed-content")
    w.page(D, "no links now")
    assert found(run(w, store), "mixed-content")[0]["rechecked"]
    w.page(D, "clean", path="/about")
    assert "Fixed" in texts(run(w, store))


def test_unconfirmed_findings_are_forgotten_after_a_month(tmp_path):
    w, store = _busy_world(), Store(tmp_path, D)
    doc = run(w, store)
    old = datetime.now(timezone.utc) - timedelta(days=40)
    for f in doc["findings"]:
        f["last_seen"] = old.isoformat()
    store.save(doc, old + timedelta(days=40, seconds=5))
    w.dead = {f"api-staging.{D}"}
    assert not found(run(w, store), "exposed-files")


def test_damaged_state(tmp_path):
    store = Store(tmp_path, D)
    run(World(), store)
    (store.dir / "99991231T000000Z.json").write_text("{broken")
    assert store.latest()["domain"] == D
    for path in store.dir.glob("*.json"):
        path.write_text("{broken")
    with pytest.raises(SnapshotError):
        store.latest()


# ---- hostile content ----

def test_page_content_cannot_escape_into_reports():
    w = World()
    w.verify()
    w.page(D, "<title>&lt;script&gt;alert(1)&lt;/script&gt; [x](javascript:1) | @team \x1b[2J</title>",
           server='<img src=x onerror=alert(1)>/1.2')
    doc = run(w)
    page, md, term = to_html(doc), to_markdown(doc), to_terminal(doc)
    assert "<script" not in page and "<img" not in page
    assert "<script" not in md and "<img" not in md and "[x](" not in md and "@team" not in md
    assert "\x1b" not in term


# ---- BBOT import ----

def test_bbot_import(tmp_path):
    path = tmp_path / "output.json"
    rows = [{"type": "DNS_NAME", "data": f"extra.{D}", "host": f"extra.{D}"},
            {"type": "DNS_NAME", "data": "other.example", "host": "other.example"},
            {"type": "FINDING", "host": f"www.{D}", "module": "nuclei",
             "data_json": {"description": "Something odd", "severity": "HIGH", "url": f"https://www.{D}/x"}}]
    path.write_text("\n".join(map(json.dumps, rows)) + "\nnot json\n[1]\n")
    names, findings = bbot.load(path, D)
    assert names == {f"extra.{D}", f"www.{D}"}
    assert findings[0].severity == "high" and findings[0].confidence == "tentative"
    w = World()
    w.dns[(f"extra.{D}", "A")] = [WEB]
    doc = run(w, bbot_files=[str(path)])
    assert doc["hosts"][f"extra.{D}"]["state"] == "live" and found(doc, "bbot")
    empty = tmp_path / "x.json"
    empty.write_text("{}")
    with pytest.raises(ValueError):
        bbot.load(empty, D)


# ---- command line ----

@pytest.fixture
def cli_world(monkeypatch):
    w = _busy_world()
    monkeypatch.setenv(ownership.ENV_KEY, KEY)
    init = Watcher.__init__

    def patched(self, *a, **k):
        init(self, *a, transport=httpx.MockTransport(w), scope_resolver=w.resolver, **k)
    monkeypatch.setattr(Watcher, "__init__", patched)
    return w


def test_cli_watch_exit_codes_and_alerts(cli_world, monkeypatch, tmp_path, capsys):
    sent = []
    monkeypatch.setenv("CROWSNEST_SLACK_WEBHOOK", "https://hooks.example/secret")
    monkeypatch.setattr("crowsnest.notify.send_webhook", lambda url, text, style: sent.append(text) or 200)
    args = ["watch", D, "--state", str(tmp_path), "--rate", "0", "--formats", "html,md", "--out", str(tmp_path / "r")]
    assert cli.main(args) == 0 and sent == []        # the first run is a baseline
    assert (tmp_path / "r.html").exists() and (tmp_path / "r.md").exists()
    cli_world.page(f"www.{D}", "SECRET_KEY=a\nDB_PASSWORD=b\n", path="/.env")
    assert cli.main(args) == 1
    assert "New problem: Environment file is public" in sent[0]
    assert cli.main(args) == 0                       # known now
    assert cli.main(args + ["--fail-on", "any"]) == 1
    assert "hooks.example" not in capsys.readouterr().err


def test_cli_email_alert(cli_world, monkeypatch, tmp_path):
    sent = {}
    monkeypatch.setenv("CROWSNEST_SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("CROWSNEST_EMAIL_TO", "sec@example.com, ops@example.com")
    monkeypatch.setattr("crowsnest.notify.send_email",
                        lambda text, **kw: sent.update(text=text, to=kw["recipients"]))
    args = ["watch", D, "--state", str(tmp_path), "--rate", "0"]
    cli.main(args)                      # baseline, no changes, no email
    assert not sent
    cli_world.page(f"www.{D}", "SECRET_KEY=a\nDB_PASSWORD=b\n", path="/.env")
    cli.main(args)
    assert sent["to"] == ["sec@example.com", "ops@example.com"] and "New problem" in sent["text"]


def test_cli_discover_contacts_nothing_and_saves_nothing(cli_world, tmp_path):
    assert cli.main(["discover", D]) == 0
    assert cli_world.contacted == [] and not (tmp_path / "data").exists()


def test_cli_rejects_bad_input():
    for argv in (["discover", "nope"], ["discover", D, "--formats", "pdf", "--out", "x"],
                 ["discover", D, "--formats", "html"]):
        with pytest.raises(SystemExit):
            cli.main(argv)


def _today():
    return datetime.now(timezone.utc).date().isoformat()


def test_certificate_watch_alerts_on_new_certs(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.issue([D, f"www.{D}"], _today())
    first = run(w, store)
    assert first["certs_ok"] and len(first["certs"]) == 1 and first["changes"] == []
    # A new certificate for a host not in the inventory is an alert.
    w.issue([f"vpn-new.{D}"], _today(), issuer="DigiCert")
    doc = run(w, store)
    cert_changes = [c for c in doc["changes"] if c["kind"] == "cert-new"]
    assert len(cert_changes) == 1
    assert "vpn-new" in cert_changes[0]["text"] and cert_changes[0]["level"] == "alert"


def test_empty_crtsh_response_never_wipes_the_cert_baseline(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.issue([D, f"www.{D}"], _today())
    first = run(w, store)
    assert len(first["certs"]) == 1
    # crt.sh now answers 200 with an empty body (its common failure mode).
    w.ct_rows = []
    doc = run(w, store)
    assert doc["certs_ok"] is False                      # paused, not "zero certificates"
    assert doc["certs"] == first["certs"]                # baseline preserved
    assert not [c for c in doc["changes"] if c["kind"] == "cert-new"]
    # When crt.sh recovers with the same cert, it is not re-announced as new.
    w.issue([D, f"www.{D}"], _today())
    assert not [c for c in run(w, store)["changes"] if c["kind"] == "cert-new"]


def test_certificate_outage_pauses_alerts(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.issue([D], _today())
    run(w, store)
    w.down = {"crt.sh"}
    doc = run(w, store)
    assert not doc["certs_ok"]
    assert not [c for c in doc["changes"] if c["kind"] == "cert-new"]
    assert "certificate transparency log could not be read" in to_html(doc)


def test_lookalike_domains_found_and_fixed(tmp_path):
    from crowsnest.surface import typosquat
    variant = next(v for v in typosquat.variants(D) if v.endswith(".com"))
    w, store = World(), Store(tmp_path, D)
    w.dns[(variant, "A")] = [OTHER]
    w.dns[(variant, "MX")] = ["10 mail." + variant + "."]
    doc = run(w, store, lookalikes=True)
    look = [f for f in doc["findings"] if f["check_id"] == "lookalike-domain"]
    assert any(f["url"] == f"dns://{variant}/" and f["severity"] == "low" for f in look)
    # If it stops resolving and we rescan, it is reported fixed.
    del w.dns[(variant, "A")]
    del w.dns[(variant, "MX")]
    assert "Fixed: Lookalike domain is registered" in texts(run(w, store, lookalikes=True))


def test_lookalikes_off_by_default():
    assert not [f for f in run(World())["findings"] if f["check_id"] == "lookalike-domain"]


def test_lookalike_not_rechecked_when_scan_skipped(tmp_path):
    from crowsnest.surface import typosquat
    variant = next(v for v in typosquat.variants(D) if v.endswith(".com"))
    w, store = World(), Store(tmp_path, D)
    w.dns[(variant, "A")] = [OTHER]
    run(w, store, lookalikes=True)
    doc = run(w, store, lookalikes=False)  # not rescanned
    look = [f for f in doc["findings"] if f["check_id"] == "lookalike-domain"]
    assert look and look[0]["rechecked"] is False  # carried forward, not declared fixed


def test_nuclei_import(tmp_path):
    path = tmp_path / "nuclei.jsonl"
    rows = [{"template-id": "tech-detect", "info": {"name": "Nginx", "severity": "info"},
             "host": f"www.{D}", "matched-at": f"https://www.{D}/"},
            {"template-id": "exposed-panel", "info": {"name": "Admin", "severity": "high"},
             "host": f"www.{D}", "matched-at": f"https://www.{D}/admin"},
            {"template-id": "x", "info": {"name": "n", "severity": "low"}, "host": "other.example"}]
    path.write_text("\n".join(map(json.dumps, rows)))
    names, findings = nuclei.load(path, D)
    assert names == {f"www.{D}"} and {f.severity for f in findings} == {"info", "high"}
    w = World()
    doc = run(w, nuclei_files=[str(path)])
    assert [f for f in doc["findings"] if f["check_id"] == "nuclei"]


def test_cert_identity_is_stable_not_the_log_entry_id():
    from datetime import datetime, timezone
    cutoff = datetime(2000, 1, 1, tzinfo=timezone.utc)
    # The same certificate appears under two crt.sh ids; it must count once.
    rows = [{"serial_number": "AB", "issuer_name": "C=US, O=Let's Encrypt", "name_value": f"a.{D}",
             "not_before": "2026-12-01T00:00:00", "id": 1},
            {"serial_number": "AB", "issuer_name": "C=US, O=Let's Encrypt", "name_value": f"a.{D}",
             "not_before": "2026-12-01T00:00:00", "id": 2}]
    parsed = certs_mod._parse(rows, D, cutoff)
    assert len(parsed) == 1 and "AB" in parsed[0].ident
    # A certificate with no serial still gets an id that is stable across runs.
    noserial = [{"issuer_name": "O=X", "name_value": f"a.{D}", "not_before": "2026-12-01T00:00:00", "id": 9}]
    a = certs_mod._parse(noserial, D, cutoff)[0].ident
    b = certs_mod._parse([dict(noserial[0], id=99)], D, cutoff)[0].ident
    assert a == b and a.startswith("h:")


@pytest.mark.asyncio
async def test_cert_recent_retries_a_transient_empty_response(monkeypatch):
    from datetime import datetime, timezone
    monkeypatch.setattr("crowsnest.surface.certs.asyncio.sleep", _instant)
    today = datetime.now(timezone.utc).date().isoformat()
    cert = [{"serial_number": "S1", "issuer_name": "O=LE", "name_value": D, "not_before": today + "T00:00:00"}]

    def make(responses):
        seq = iter(responses)
        calls = []
        def handler(request):
            calls.append(1)
            return next(seq)
        return handler, calls

    # empty once, then the real list -> retried, and the certificate is found
    handler, calls = make([httpx.Response(200, text=""), httpx.Response(200, json=cert)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        found, ok = await certs_mod.recent(c, D)
    assert ok and len(found) == 1 and len(calls) == 2
    # empty twice -> accepted as genuinely empty
    handler, _ = make([httpx.Response(200, text=""), httpx.Response(200, text="")])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        assert await certs_mod.recent(c, D) == ([], True)
    # errors -> not ok, so alerts pause instead of resetting the baseline
    handler, _ = make([httpx.Response(502), httpx.Response(502)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        assert await certs_mod.recent(c, D) == ([], False)


def test_flaky_lookalike_scan_never_declares_one_fixed(tmp_path):
    from crowsnest.surface import typosquat
    variant = next(v for v in typosquat.variants(D) if v.endswith(".com"))
    w, store = World(), Store(tmp_path, D)
    w.dns[(variant, "A")] = [OTHER]
    assert [f for f in run(w, store, lookalikes=True)["findings"] if f["check_id"] == "lookalike-domain"]
    w.broken = {variant}  # the scan is now incomplete
    doc = run(w, store, lookalikes=True)
    assert doc["lookalikes_checked"] is False
    look = [f for f in doc["findings"] if f["check_id"] == "lookalike-domain"]
    assert look and look[0]["rechecked"] is False
    assert "Fixed: Lookalike" not in texts(doc)


def test_issues_group_places():
    doc = run(_busy_world())
    assert len(issues(doc)) < len(doc["findings"])
    assert ipaddress.ip_address(WEB).is_global


# ---- flaws attackers use ----

def test_exploited_flaws_come_first_and_survive_an_outage(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.verify()
    w.ports = {WEB: {"ports": [443], "vulns": [f"CVE-2026-{n}" for n in range(1000, 1012)] + ["CVE-2021-41773"], "hostnames": []}}
    w.exploited = ["CVE-2021-41773", "CVE-2020-0001"]
    first = found(run(w, store), "host-cve")[0]
    assert first["severity"] == "medium" and "Attackers are known to use CVE-2021-41773" in first["evidence"]
    assert first["evidence"].index("CVE-2021-41773") < first["evidence"].index("CVE-2026-")
    w.down.add("www.cisa.gov")
    again = run(w, store)
    assert found(again, "host-cve")[0]["severity"] == "medium" and again["known_exploited"] == ["CVE-2021-41773"]


def test_flaws_nobody_uses_stay_low():
    w = World()
    w.verify()
    w.ports = {WEB: {"ports": [443], "vulns": ["CVE-2026-1000"], "hostnames": []}}
    w.exploited = ["CVE-2021-41773"]
    f = found(run(w), "host-cve")[0]
    assert f["severity"] == "low" and "Attackers" not in f["evidence"]


# ---- scripts from other companies ----

def _shop(*hosts, login=False):
    tags = "".join(f'<script src="https://{h}/a.js"></script>' for h in hosts)
    return f"<title>Shop</title>{tags}" + ("<input type=password>" if login else "")


def test_new_script_host_is_news_once_and_louder_on_a_login_page(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.verify()
    for host in ("js.stripe.test", "cdn.new.test"):
        w.dns[(host, "A")] = [OTHER]
    w.page(f"www.{D}", _shop("js.stripe.test", f"static.{D}", login=True))
    first = run(w, store)
    assert first["hosts"][f"www.{D}"]["web"]["scripts"] == ["js.stripe.test"]  # your own hosts are not outsiders
    w.page(f"www.{D}", _shop("js.stripe.test", "cdn.new.test", login=True))
    change = [c for c in run(w, store)["changes"] if c["kind"] == "script-new"]
    assert len(change) == 1 and "cdn.new.test" in change[0]["text"] and change[0]["level"] == "alert"
    w.page(f"www.{D}", _shop("js.stripe.test"))
    assert not [c for c in run(w, store)["changes"] if c["kind"] == "script-new"]
    w.page(f"www.{D}", _shop("js.stripe.test", "cdn.new.test"))
    again = run(w, store)
    assert not [c for c in again["changes"] if c["kind"] == "script-new"]  # seen before, not news
    for text in (to_html(again), to_markdown(again)):
        assert "Scripts from other companies" in text and "stripe" in text


def test_state_saved_by_an_older_version_does_not_raise_script_alarms(tmp_path):
    w, store = World(), Store(tmp_path, D)
    w.verify()
    w.page(f"www.{D}", _shop("cdn.new.test"))
    w.dns[("cdn.new.test", "A")] = [OTHER]
    path = run(w, store)["saved_to"]
    doc = json.loads(open(path).read())
    for key in ("script_hosts", "accepted", "known_exploited"):
        doc.pop(key)
    open(path, "w").write(json.dumps(doc))
    assert not [c for c in run(w, store)["changes"] if c["kind"] == "script-new"]


# ---- accepted risks ----

def test_accepted_risk_leaves_the_list_is_counted_and_comes_back(tmp_path):
    from datetime import date
    from crowsnest.accepted import Entry
    w, store = World(), Store(tmp_path, D)
    w.verify()
    w.page(f"www.{D}", "<title>Hi</title>")
    target = found(run(w, store), "security-headers")[0]
    entry = Entry("Until the relaunch", date(2099, 1, 1), fingerprint=target["fingerprint"])
    doc = run(w, store, accepted=[entry])
    assert target["fingerprint"] not in {f["fingerprint"] for f in doc["findings"]}
    assert doc["accepted"][0]["accepted"]["reason"] == "Until the relaunch"
    assert doc["accepted"][0]["first_seen"] == target["first_seen"]
    assert not doc["changes"] and "Until the relaunch" in to_terminal(doc)
    back = run(w, store)
    assert [c["kind"] for c in back["changes"]] == ["finding-new"]


def test_the_same_accepted_risk_on_several_sites_is_named_once(tmp_path):
    from datetime import date
    from crowsnest.accepted import Entry
    w = World()
    w.verify()
    doc = run(w, Store(tmp_path, D), accepted=[Entry("The host does this", date(2099, 1, 1), check="security-txt")])
    assert len(doc["accepted"]) > 1 and to_terminal(doc).count("The host does this") == 1
