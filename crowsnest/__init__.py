"""crowsnest - a safe-by-design web security hygiene scanner.

crowsnest looks for configuration and hygiene weaknesses on web targets you are
authorized to test, and reports every finding with directly observed, reproducible
evidence. It is deliberately NOT an exploitation framework: it ships no payload
obfuscation, no WAF/anti-bot evasion, no exploit generation, and no webshell logic.
See SECURITY.md for the full list of non-goals.
"""

__version__ = "0.3.1"
__all__ = ["__version__"]
