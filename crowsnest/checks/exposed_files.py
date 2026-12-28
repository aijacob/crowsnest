from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from ..findings import Finding
from ..http import ScopedClient
from ..scope import ScopeError
from .base import Check


@dataclass(frozen=True)
class _File:
    path: str
    proof: re.Pattern  # what the file itself contains, so an error page never counts
    title: str
    severity: str
    fix: str
    show_names: bool = False  # list variable names (never values) as evidence


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern.encode(), re.MULTILINE)


_ROTATE = "Remove it from the web root and change every password and key it contains."
_ENV = _rx(r"^(?:export\s+)?([A-Z][A-Z0-9_]{2,})=")
_DUMP = _rx(r"^-- (?:MySQL dump|MariaDB dump|PostgreSQL database dump)")
_WP = _rx(r"define\(\s*['\"]DB_PASSWORD['\"]")

_AGENT_RX = _rx(r'\A\s*\{[\s\S]*"(?:permissions|hooks|env|enabledMcpjsonServers|enableAllProjectMcpServers)"\s*:')
_AGENT = ("Block dotfiles on the web server and deploy only the built site. These files often hold tokens for "
          "other services: change any that are in it.")

FILES: tuple[_File, ...] = (
    _File("/.env", _ENV, "Environment file is public", "critical", _ROTATE, True),
    _File("/.env.local", _ENV, "Environment file is public", "critical", _ROTATE, True),
    _File("/.env.production", _ENV, "Environment file is public", "critical", _ROTATE, True),
    _File("/.git/HEAD", _rx(r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"), "Git repository is public", "high",
          "Block /.git on the web server, then change any secret that was ever committed."),
    _File("/.svn/wc.db", _rx(r"\ASQLite format 3"), "Subversion data is public", "high",
          "Block /.svn on the web server."),
    _File("/wp-config.php.bak", _WP, "WordPress configuration backup is public", "critical", _ROTATE),
    _File("/wp-config.php~", _WP, "WordPress configuration backup is public", "critical", _ROTATE),
    _File("/wp-config.old", _WP, "WordPress configuration backup is public", "critical", _ROTATE),
    _File("/backup.sql", _DUMP, "Database backup is public", "critical", _ROTATE),
    _File("/dump.sql", _DUMP, "Database backup is public", "critical", _ROTATE),
    _File("/database.sql", _DUMP, "Database backup is public", "critical", _ROTATE),
    _File("/wp-content/debug.log", _rx(r"PHP (?:Notice|Warning|Deprecated|Fatal error|Parse error):"),
          "WordPress debug log is public", "medium",
          "Turn off WP_DEBUG_LOG on the live site and delete the file."),
    _File("/phpinfo.php", _rx(r"<title>(?:PHP [\d.]+[^<]*- )?phpinfo\(\)</title>"), "phpinfo page is public",
          "medium", "Delete the file."),
    _File("/info.php", _rx(r"<title>(?:PHP [\d.]+[^<]*- )?phpinfo\(\)</title>"), "phpinfo page is public",
          "medium", "Delete the file."),
    _File("/server-status", _rx(r"<title>Apache Status</title>"), "Apache status page is public", "medium",
          "Restrict mod_status to local addresses."),
    _File("/.htpasswd", _rx(r"^[^:\s<]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\})"), "Password file is public", "high",
          "Block dotfiles on the web server and change those passwords."),
    _File("/.npmrc", _rx(r"_authToken="), "npm credentials are public", "critical", _ROTATE),
    _File("/.aws/credentials", _rx(r"^aws_secret_access_key"), "AWS credentials are public", "critical", _ROTATE),
    _File("/.DS_Store", _rx(r"\A\x00\x00\x00\x01Bud1"), "macOS folder listing is public", "low",
          "Delete .DS_Store and block dotfiles on the web server."),
    _File("/actuator/env", _rx(r'"propertySources"\s*:'), "Spring Boot settings are public", "high",
          "Require a login for /actuator, or expose only the health endpoint."),
    _File("/docker-compose.yml", _rx(r"^services:"), "docker-compose file is public", "medium",
          "Remove it from the web root. It often names images, ports and environment secrets."),
    _File("/docker-compose.yaml", _rx(r"^services:"), "docker-compose file is public", "medium",
          "Remove it from the web root. It often names images, ports and environment secrets."),
    _File("/.gitlab-ci.yml", _rx(r"^(stages|script|image|variables):"), "CI pipeline file is public", "low",
          "Remove it from the web root; it can reveal build steps and deploy targets."),
    _File("/.ssh/id_rsa", _rx(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
          "Private SSH key is public", "critical",
          "Remove it from the web root and rotate the key pair on every host that trusted it."),
    _File("/id_rsa", _rx(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"),
          "Private SSH key is public", "critical",
          "Remove it from the web root and rotate the key pair on every host that trusted it."),
    _File("/.vscode/sftp.json", _rx(r'"(?:password|privateKeyPath)"\s*:'), "Deploy credentials are public",
          "critical", _ROTATE),
    _File("/.git-credentials", _rx(r"^https?://[^\s:@/]+:[^\s@/]+@"), "Git login is public", "critical", _ROTATE),
    _File("/.docker/config.json", _rx(r'"auths"\s*:\s*\{'), "Docker registry login is public", "critical", _ROTATE),
    _File("/terraform.tfstate", _rx(r'"terraform_version"\s*:'), "Terraform state is public", "critical",
          "Remove it from the web root, keep state in a private backend, and change every secret it holds. "
          "State files store passwords and keys as plain text."),
    # What coding agents and editors keep in a project folder. Uploading the whole folder publishes it.
    _File("/.mcp.json", _rx(r'"mcpServers"\s*:'), "AI tool settings are public", "medium", _AGENT),
    _File("/.cursor/mcp.json", _rx(r'"mcpServers"\s*:'), "AI tool settings are public", "medium", _AGENT),
    _File("/.claude/settings.json", _AGENT_RX, "AI agent settings are public", "low", _AGENT),
    _File("/.claude/settings.local.json", _AGENT_RX, "AI agent settings are public", "medium", _AGENT),
)


class ExposedFilesCheck(Check):
    """Asks for files that should never be public, one GET each, and reports only when
    the reply contains that file's own signature. Reads the first 64 KB and keeps none
    of it: evidence lists variable names at most, never values."""

    id = "exposed-files"
    title = "Private files reachable from the web"
    mode = "active"

    def __init__(self) -> None:
        self._done: set[str] = set()

    async def probe(self, client: ScopedClient, url: str) -> list[Finding]:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in self._done:
            return []
        self._done.add(origin)
        findings: list[Finding] = []
        failures = 0
        for item in FILES:
            target = origin + item.path
            try:
                resp = await client.get(target, follow=False, max_body=65_536)
            except (httpx.HTTPError, ScopeError):
                failures += 1
                if failures >= 3:
                    raise
                continue
            if resp.status_code != 200 or not item.proof.search(resp.content):
                continue
            detail = "."
            if item.show_names:
                names = [n.decode() for n in dict.fromkeys(item.proof.findall(resp.content))]
                if len(names) < 2 or b"<html" in resp.content[:2000].lower():
                    continue
                detail = f" ({', '.join(names[:8])}{', ...' if len(names) > 8 else ''}; values not kept)."
            findings.append(Finding(
                check_id=self.id, title=item.title, severity=item.severity, url=target,
                evidence=f"GET {target} returned HTTP 200 with that file's contents{detail}",
                remediation=item.fix, key=item.path))
        return findings
