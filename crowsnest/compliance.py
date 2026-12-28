"""Map findings to compliance controls.

Pragmatic, defensible mappings from each check to the control(s) it most directly
evidences in PCI-DSS v4.0, ISO 27001:2022 (Annex A), and SOC 2 (Common Criteria).
This is guidance for prioritization, not a certification.
"""

from __future__ import annotations

# check_id -> framework -> [control ids]
_MAP: dict[str, dict[str, list[str]]] = {
    "security-headers": {
        "pci-dss-4.0": ["6.2.4", "6.4.1"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC6.1", "CC6.7"],
    },
    "cookie-security": {
        "pci-dss-4.0": ["6.2.4", "8.3.1"],
        "iso-27001-2022": ["A.8.5", "A.8.24"],
        "soc2": ["CC6.1"],
    },
    "cors-reflection": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC6.1"],
    },
    "https-redirect": {
        "pci-dss-4.0": ["4.2.1"],
        "iso-27001-2022": ["A.8.24"],
        "soc2": ["CC6.7"],
    },
    "tls-config": {
        "pci-dss-4.0": ["4.2.1", "4.2.1.1"],
        "iso-27001-2022": ["A.8.24"],
        "soc2": ["CC6.7"],
    },
    "mixed-content": {
        "pci-dss-4.0": ["4.2.1"],
        "iso-27001-2022": ["A.8.24"],
        "soc2": ["CC6.7"],
    },
    "subresource-integrity": {
        "pci-dss-4.0": ["6.4.3", "11.6.1"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC7.1"],
    },
    "directory-listing": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.9"],
        "soc2": ["CC6.1"],
    },
    "cache-control": {
        "pci-dss-4.0": ["3.3.1"],
        "iso-27001-2022": ["A.8.10"],
        "soc2": ["CC6.1"],
    },
    "open-redirect": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC6.1"],
    },
    "info-disclosure": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.8"],
        "soc2": ["CC7.1"],
    },
    "inline-active-content": {
        "pci-dss-4.0": ["6.2.4", "6.4.1"],
        "iso-27001-2022": ["A.8.26", "A.8.28"],
        "soc2": ["CC6.1", "CC6.8"],
    },
    "url-text-reflection": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC6.1"],
    },
    "exposed-token": {
        "pci-dss-4.0": ["6.3.1", "8.3.1"],
        "iso-27001-2022": ["A.8.5", "A.8.12"],
        "soc2": ["CC6.1"],
    },
    "exposed-files": {
        "pci-dss-4.0": ["6.2.4", "8.3.1"],
        "iso-27001-2022": ["A.8.9", "A.8.12"],
        "soc2": ["CC6.1"],
    },
    "exposed-secret": {
        "pci-dss-4.0": ["6.3.1", "8.3.1"],
        "iso-27001-2022": ["A.8.5", "A.8.12"],
        "soc2": ["CC6.1"],
    },
    "js-library": {
        "pci-dss-4.0": ["6.3.2", "6.3.3"],
        "iso-27001-2022": ["A.8.8"],
        "soc2": ["CC7.1"],
    },
    "security-txt": {"iso-27001-2022": ["A.5.5", "A.8.8"], "soc2": ["CC2.3"]},
    "spf": {"pci-dss-4.0": ["5.4.1"], "iso-27001-2022": ["A.5.14"], "soc2": ["CC6.7"]},
    "dmarc": {"pci-dss-4.0": ["5.4.1"], "iso-27001-2022": ["A.5.14"], "soc2": ["CC6.7"]},
    "dangling-dns": {"pci-dss-4.0": ["1.2.4"], "iso-27001-2022": ["A.8.9", "A.8.20"], "soc2": ["CC6.1"]},
    "subdomain-takeover": {"pci-dss-4.0": ["1.2.4"], "iso-27001-2022": ["A.8.9", "A.8.20"], "soc2": ["CC6.1"]},
    "exposed-service": {"pci-dss-4.0": ["1.3.1", "1.4.2"], "iso-27001-2022": ["A.8.20"], "soc2": ["CC6.6"]},
    "host-cve": {"pci-dss-4.0": ["6.3.1", "6.3.3"], "iso-27001-2022": ["A.8.8"], "soc2": ["CC7.1"]},
    "private-address": {"pci-dss-4.0": ["1.4.5"], "iso-27001-2022": ["A.8.20"], "soc2": ["CC6.1"]},
    "exposed-panel": {
        "pci-dss-4.0": ["1.3.1", "6.2.4", "7.2.1"],
        "iso-27001-2022": ["A.8.3", "A.8.20"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "third-party-script": {
        "pci-dss-4.0": ["6.4.3", "11.6.1"],
        "iso-27001-2022": ["A.5.21", "A.8.23"],
        "soc2": ["CC6.8", "CC9.2"],
    },
    "end-of-support": {
        "pci-dss-4.0": ["6.3.3", "12.3.4"],
        "iso-27001-2022": ["A.8.8"],
        "soc2": ["CC7.1"],
    },
    "exposed-mcp": {
        "pci-dss-4.0": ["6.2.4", "7.2.1"],
        "iso-27001-2022": ["A.8.3", "A.8.20"],
        "soc2": ["CC6.1", "CC6.6"],
    },
    "api-exposure": {
        "pci-dss-4.0": ["6.2.4"],
        "iso-27001-2022": ["A.8.26"],
        "soc2": ["CC6.1"],
    },
    "mta-sts": {"pci-dss-4.0": ["4.2.1"], "iso-27001-2022": ["A.5.14", "A.8.24"], "soc2": ["CC6.7"]},
    "tls-rpt": {"iso-27001-2022": ["A.5.14"], "soc2": ["CC7.2"]},
    "dkim": {"pci-dss-4.0": ["5.4.1"], "iso-27001-2022": ["A.5.14"], "soc2": ["CC6.7"]},
    "bimi": {"iso-27001-2022": ["A.5.14"], "soc2": ["CC6.7"]},
    "dns-redundancy": {"iso-27001-2022": ["A.8.14"], "soc2": ["A1.2"]},
    "origin-exposed": {"iso-27001-2022": ["A.8.20"], "soc2": ["CC6.6"]},
    "delivery": {"iso-27001-2022": ["A.8.6"], "soc2": ["A1.1"]},
    "dnssec": {"iso-27001-2022": ["A.8.20"], "soc2": ["CC6.1"]},
    "lookalike-domain": {"iso-27001-2022": ["A.5.14", "A.8.23"], "soc2": ["CC6.1"]},
    "nuclei": {"pci-dss-4.0": ["6.3.1", "11.3.1"], "iso-27001-2022": ["A.8.8"], "soc2": ["CC7.1"]},
    "cve-known": {
        "pci-dss-4.0": ["6.3.1", "6.3.3", "11.3.1"],
        "iso-27001-2022": ["A.8.8"],
        "soc2": ["CC7.1"],
    },
    "mobile-ats": {"pci-dss-4.0": ["4.2.1"], "iso-27001-2022": ["A.8.24"], "soc2": ["CC6.7"]},
    "mobile-secret": {"pci-dss-4.0": ["6.3.1", "8.3.1"], "iso-27001-2022": ["A.8.24"], "soc2": ["CC6.1"]},
    "mobile-debuggable": {"pci-dss-4.0": ["6.2.4"], "iso-27001-2022": ["A.8.25"], "soc2": ["CC8.1"]},
    "mobile-cleartext": {"pci-dss-4.0": ["4.2.1"], "iso-27001-2022": ["A.8.24"], "soc2": ["CC6.7"]},
}

FRAMEWORKS = ("pci-dss-4.0", "iso-27001-2022", "soc2")


def controls_for(check_id: str) -> dict[str, list[str]]:
    return _MAP.get(check_id, {})
