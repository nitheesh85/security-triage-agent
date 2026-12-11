"""Parsers for OWASP ZAP JSON reports and Nmap XML output. Read-only: nothing here scans anything."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from .models import Finding


class ParseError(ValueError):
    pass


ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}

# service name or port -> (title, severity, advice). Illustrative rules, not a vulnerability database.
RISKY_SERVICES = {
    "telnet": ("Telnet exposed", "critical",
               "Disable telnet and use SSH with key-based login. Block the port at the firewall."),
    "ftp": ("FTP exposed", "medium",
            "Replace FTP with SFTP or FTPS. If FTP must stay, restrict it to known source addresses."),
    "microsoft-ds": ("SMB exposed", "high",
                     "Do not expose SMB to untrusted networks. Block ports 139 and 445 at the firewall."),
    "ms-wbt-server": ("RDP exposed", "high",
                      "Put RDP behind a VPN or gateway with multi-factor authentication. Block it at the firewall."),
    "vnc": ("VNC exposed", "high",
            "Tunnel VNC through SSH or a VPN and require strong authentication."),
    "mysql": ("Database port exposed (MySQL)", "high",
              "Bind the database to private interfaces and allow only application servers through the firewall."),
    "postgresql": ("Database port exposed (PostgreSQL)", "high",
                   "Bind the database to private interfaces and allow only application servers through the firewall."),
    "ms-sql-s": ("Database port exposed (SQL Server)", "high",
                 "Bind the database to private interfaces and allow only application servers through the firewall."),
    "mongodb": ("Database port exposed (MongoDB)", "high",
                "Bind the database to private interfaces and require authentication."),
    "redis": ("Database port exposed (Redis)", "high",
              "Bind Redis to private interfaces and require authentication."),
}
PORT_TO_SERVICE = {23: "telnet", 21: "ftp", 445: "microsoft-ds", 3389: "ms-wbt-server", 5900: "vnc",
                   3306: "mysql", 5432: "postgresql", 1433: "ms-sql-s", 27017: "mongodb", 6379: "redis"}

# product keyword -> first supported (major, minor). Illustrative list for the demo.
EOL_RULES = [("openssh", (7, 4)), ("apache httpd", (2, 4)), ("mysql", (5, 7)), ("vsftpd", (3, 0))]


def _strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text or "")).strip()


def _host(uri: str) -> str:
    return urlparse(uri).hostname or uri


def parse_zap(data: dict) -> list[Finding]:
    """Flatten a ZAP JSON report into one Finding per alert instance."""
    if not isinstance(data, dict) or "site" not in data:
        raise ParseError("not a ZAP JSON report (missing 'site')")
    findings: list[Finding] = []
    for site in data["site"]:
        for alert in site.get("alerts", []):
            title = alert.get("name") or alert.get("alert") or "Unnamed alert"
            severity = ZAP_RISK.get(str(alert.get("riskcode", "0")), "info")
            cwe = str(alert.get("cweid", "")).strip()
            cwe_id = f"CWE-{cwe}" if cwe not in ("", "0", "-1") else None
            solution = _strip_html(alert.get("solution", ""))
            for inst in alert.get("instances") or [{}]:
                uri = inst.get("uri") or site.get("@name", "")
                findings.append(Finding("zap", title, severity, uri, _host(uri),
                                        inst.get("evidence", "") or "", cwe_id, solution))
    return findings


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version.split("p")[0])[:3])


def is_outdated(product: str, version: str) -> bool:
    for keyword, minimum in EOL_RULES:
        if keyword in product.lower() and version:
            parsed = _version_tuple(version)
            return len(parsed) >= 2 and parsed[:2] < minimum
    return False


def parse_nmap(xml_text: str) -> list[Finding]:
    """Turn open ports from `nmap -sV -oX` output into findings."""
    if "<!ENTITY" in xml_text or "<!DOCTYPE" in xml_text:
        raise ParseError("XML with DTD or entity declarations is rejected")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ParseError(f"invalid Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ParseError("not an Nmap XML report (root is not <nmaprun>)")

    findings: list[Finding] = []
    for host in root.findall("host"):
        address = host.find("address")
        if address is None:
            continue
        ip = address.get("addr", "unknown")
        name_el = host.find("./hostnames/hostname")
        label = name_el.get("name") if name_el is not None else ip
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = int(port.get("portid", "0"))
            service = port.find("service")
            name = service.get("name", "unknown") if service is not None else "unknown"
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            asset = f"{label}:{portid}/{port.get('protocol', 'tcp')}"
            banner = " ".join(x for x in (name, product, version) if x)

            rule = RISKY_SERVICES.get(name) or RISKY_SERVICES.get(PORT_TO_SERVICE.get(portid, ""))
            if rule:
                title, severity, advice = rule
                findings.append(Finding("nmap", title, severity, asset, ip, banner, None, advice))
            if product and is_outdated(product, version):
                findings.append(Finding(
                    "nmap", f"Outdated {product} {version}", "medium", asset, ip, banner, None,
                    f"Upgrade {product} to a supported release and apply current security patches."))
            if not rule:
                findings.append(Finding("nmap", f"Open port {portid}/{port.get('protocol', 'tcp')} ({name})",
                                        "info", asset, ip, banner, None, ""))
    return findings


def parse_file(path: str | Path) -> list[Finding]:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            return parse_zap(json.loads(text))
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON in {path.name}: {exc}") from exc
    if suffix == ".xml":
        return parse_nmap(text)
    raise ParseError(f"unsupported file type {suffix!r} (use .json for ZAP, .xml for Nmap)")
