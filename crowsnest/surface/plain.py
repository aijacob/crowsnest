"""What each finding means to someone who runs a business, not a scanner."""

from __future__ import annotations

WHY = {
    "exposed-files": "Anyone who types the address can download this file. Automated bots ask every website "
                     "for these exact names.",
    "exposed-secret": "This key is delivered to every visitor's browser. Whoever copies it can use the "
                      "service as you, at your cost and with your data.",
    "exposed-token": "Whoever copies this token controls the bot.",
    "subdomain-takeover": "Your subdomain points at an account that no longer exists on that platform. "
                          "Someone else can open it and publish a page under your name.",
    "dangling-dns": "DNS still points at a name nobody holds. Whoever takes that name receives what was "
                    "meant for you.",
    "tls-config": "Browsers warn visitors away, or connections can be read by others on the network.",
    "https-redirect": "Visitors who arrive over plain HTTP stay there, where the connection can be read "
                      "or altered.",
    "domain-expiry": "If the registration ends, your site and email stop, and anyone can buy the name.",
    "transfer-lock": "Without the lock, one compromised registrar login is enough to move the domain away.",
    "exposed-service": "Services like this are meant for internal use. Attackers scan the whole internet "
                       "for them and try passwords around the clock.",
    "host-cve": "The version on record has published flaws. It may already be patched.",
    "cve-known": "The version your server announces has published flaws. It may already be patched.",
    "js-library": "Your pages load an old copy of a library with a published flaw.",
    "spf": "SPF tells other mail servers who may send as you. When it's wrong, fakes get through or your "
           "own mail lands in spam.",
    "dmarc": "Without an enforced DMARC policy, other people can send email that appears to come from "
             "your address.",
    "security-headers": "These instructions tell the browser to block common attacks. Without them, a small "
                        "bug elsewhere does more damage.",
    "cookie-security": "Without these flags, a login cookie is easier to steal or misuse.",
    "cors-reflection": "Other websites can read responses meant for your signed-in users.",
    "mixed-content": "Part of a secure page loads insecurely, so it can be swapped in transit.",
    "subresource-integrity": "Your page runs code from another company's server. If that file is changed, "
                             "your visitors run the changed version.",
    "directory-listing": "Visitors can browse the folder and find files you never linked to.",
    "cache-control": "A shared cache may store a page that was personal to one visitor.",
    "open-redirect": "A link that starts with your address can send people to a fake site.",
    "info-disclosure": "Exact version numbers help an attacker pick what to try.",
    "inline-active-content": "An uploaded file can run as a page on your site.",
    "url-text-reflection": "Someone can craft a link that puts their own message on your page.",
    "test-site": "Test sites tend to run older code and weaker passwords, and they are easy to forget.",
    "private-address": "The record tells outsiders how your internal network is numbered.",
    "dnssec": "DNSSEC lets others check that DNS answers really come from you. Optional for most sites.",
    "dns-redundancy": "Everything you have online depends on one machine answering. When it does not, your site and "
                      "mail disappear.",
    "origin-exposed": "Your CDN filters attacks, but only for visitors who come through it. Whoever knows the server's "
                      "own address goes around it.",
    "delivery": "Not a security problem. Visitors wait longer and you pay for more traffic than needed.",
    "caa": "A CAA record limits which companies may issue certificates for you. Optional, and quick to add.",
    "security-txt": "It gives people who spot a problem a way to tell you before they tell others.",
    "exposed-panel": "This admin or database tool answers to the whole internet. Attackers find these in "
                     "minutes and hammer them with password guesses or known exploits.",
    "api-exposure": "Your API is describing its full shape, or its docs are public. That hands an attacker "
                    "a map of every endpoint to probe.",
    "third-party-script": "A script from another company runs with the full rights of your page. It can read what "
                          "visitors type, including passwords and card numbers.",
    "end-of-support": "New holes in this version stay open, because nobody releases fixes for it any more.",
    "exposed-mcp": "This is a door built for AI agents. Whoever finds it can ask your server to run its tools, "
                   "and most such servers have no login.",
    "mta-sts": "Without MTA-STS, mail to you can be delivered over an unencrypted or downgraded connection "
               "that someone on the network path can read.",
    "tls-rpt": "TLS reporting tells you when other servers fail to deliver mail to you securely. Without it "
               "you never hear about those failures.",
    "dkim": "DKIM signs your outgoing mail so receivers can tell it is really from you. Without it, more of "
            "your mail is treated as suspicious, and spoofing is easier.",
    "bimi": "BIMI shows your verified logo next to your mail in supporting inboxes. It needs enforced DMARC "
            "first, and is optional.",
    "lookalike-domain": "A domain that looks like yours is registered. These are often set up to phish your "
                        "customers or staff by impersonating you.",
    "nuclei": "Imported from a Nuclei scan. crowsnest has not confirmed it.",
    "bbot": "Imported from a BBOT scan. crowsnest has not confirmed it.",
}


def why(check_id: str) -> str:
    return WHY.get(check_id, "")
