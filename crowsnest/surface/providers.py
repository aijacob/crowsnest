"""Who runs the service behind a CNAME.

Used for two things. Hosts that live on someone else's platform (a Shopify store,
a help desk) are only looked at, never probed, because proving you own the domain
does not make the platform yours. And a CNAME that points at a platform where the
site no longer exists can be claimed by anyone, so those are reported.

`gone` is the text the platform itself shows for an unclaimed site. It is matched
only when the CNAME already points at that platform.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Provider:
    name: str
    kind: str  # "cdn" fronts your own site | "host" runs your code | "saas" runs theirs
    suffixes: tuple[str, ...]
    gone: tuple[str, ...] = ()


PROVIDERS: tuple[Provider, ...] = (
    Provider("Cloudflare", "cdn", ("cdn.cloudflare.net",)),
    Provider("Amazon CloudFront", "cdn", ("cloudfront.net",)),
    Provider("Fastly", "cdn", ("fastly.net", "fastlylb.net"), ("Fastly error: unknown domain",)),
    Provider("Akamai", "cdn", ("akamaiedge.net", "edgekey.net", "edgesuite.net", "akamai.net")),
    Provider("Azure Front Door", "cdn", ("azurefd.net", "azureedge.net")),
    Provider("Hostinger CDN", "cdn", ("cdn.hstgr.net",)),
    Provider("GitHub Pages", "host", ("github.io",), ("There isn't a GitHub Pages site here.",)),
    Provider("GitLab Pages", "host", ("gitlab.io",)),
    Provider("Vercel", "host", ("vercel.app", "vercel-dns.com", "now.sh")),
    Provider("Netlify", "host", ("netlify.app", "netlify.com", "netlifyglobalcdn.com")),
    Provider("Heroku", "host", ("herokuapp.com", "herokudns.com", "herokussl.com"),
             ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    Provider("Render", "host", ("onrender.com",)),
    Provider("Railway", "host", ("railway.app",)),
    Provider("Fly.io", "host", ("fly.dev",)),
    Provider("Firebase", "host", ("firebaseapp.com", "web.app")),
    Provider("Amazon S3", "host", ("s3.amazonaws.com", "amazonaws.com"),
             ("The specified bucket does not exist", "NoSuchBucket")),
    Provider("Azure", "host", ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
                               "blob.core.windows.net", "trafficmanager.net")),
    Provider("Pantheon", "host", ("pantheonsite.io",), ("The gods are wise, but do not know of the site",)),
    Provider("Surge", "host", ("surge.sh",), ("project not found",)),
    Provider("Shopify", "saas", ("myshopify.com",), ("Sorry, this shop is currently unavailable.",)),
    Provider("Wix", "saas", ("wixdns.net", "wixsite.com")),
    Provider("Squarespace", "saas", ("squarespace.com",)),
    Provider("Webflow", "saas", ("webflow.com", "webflow.io")),
    Provider("WordPress.com", "saas", ("wordpress.com",)),
    Provider("Tumblr", "saas", ("domains.tumblr.com",),
             ("Whatever you were looking for doesn't currently exist at this address",)),
    Provider("Ghost", "saas", ("ghost.io",),
             ("The thing you were looking for is no longer here, or never was",)),
    Provider("HubSpot", "saas", ("hubspot.net", "hs-sites.com", "hubspotemail.net")),
    Provider("Zendesk", "saas", ("zendesk.com",), ("Help Center Closed",)),
    Provider("Freshdesk", "saas", ("freshdesk.com",)),
    Provider("Intercom", "saas", ("custom.intercom.help",), ("Uh oh. That page doesn't exist.",)),
    Provider("Help Scout", "saas", ("helpscoutdocs.com",), ("No settings were found for this company",)),
    Provider("ReadMe", "saas", ("readme.io",), ("Project doesnt exist... yet!",)),
    Provider("Statuspage", "saas", ("statuspage.io",)),
    Provider("Unbounce", "saas", ("unbouncepages.com",)),
    Provider("Google Workspace", "saas", ("ghs.googlehosted.com", "ghs.google.com")),
    Provider("Zoho", "saas", ("zoho.com", "zohosites.com", "zohohost.com")),
    Provider("Mailchimp", "saas", ("mcsv.net", "mailchimpsites.com")),
    Provider("SendGrid", "saas", ("sendgrid.net",)),
    Provider("Microsoft 365", "saas", ("outlook.com", "office.com", "lync.com",
                                       "microsoftonline.com", "manage.microsoft.com")),
    Provider("Calendly", "saas", ("calendly.com",)),
    Provider("Framer", "saas", ("framer.app", "framer.website")),
)


def identify(chain: list[str]) -> Provider | None:
    """The provider behind a CNAME chain. The first hop that is known wins."""
    for target in chain:
        for provider in PROVIDERS:
            if any(target == s or target.endswith("." + s) for s in provider.suffixes):
                return provider
    return None
