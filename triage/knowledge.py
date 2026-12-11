"""Curated remediation advice. Matched by title keyword first, then CWE, then the scanner's own text."""
from __future__ import annotations

from .models import Finding

BY_KEYWORD = [
    ("content security policy", "Send a Content-Security-Policy header that limits script and frame sources, "
                                "starting in report-only mode, then enforce it."),
    ("anti-clickjacking", "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none') on every page."),
    ("x-frame-options", "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none') on every page."),
    ("x-content-type-options", "Send X-Content-Type-Options: nosniff on every response."),
    ("strict-transport", "Send Strict-Transport-Security with a long max-age once HTTPS works everywhere."),
    ("directory browsing", "Disable directory listing on the web server and remove files that should not be public."),
    ("cookie no httponly", "Set the HttpOnly flag on session cookies so scripts cannot read them."),
    ("cookie without secure", "Set the Secure flag so cookies are only sent over HTTPS."),
    ("server leaks", "Remove version details from the Server and X-Powered-By headers."),
    ("suspicious comments", "Strip comments that mention credentials, keys or internal paths from production builds."),
    ("cross-domain misconfiguration", "Replace wildcard CORS rules with an explicit list of trusted origins."),
]
BY_CWE = {
    "CWE-89": "Use parameterized queries or an ORM for every database call. Never build SQL from user input.",
    "CWE-79": "Encode output for its context (HTML, attribute, JavaScript) and add a Content-Security-Policy.",
    "CWE-1004": "Set the HttpOnly flag on session cookies so scripts cannot read them.",
    "CWE-1021": "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none') on every page.",
    "CWE-693": "Add the missing protective header and verify it with a header scanner.",
    "CWE-548": "Disable directory listing on the web server.",
    "CWE-200": "Remove unnecessary information from responses, headers and comments.",
    "CWE-352": "Add anti-CSRF tokens to every state-changing request.",
}
FALLBACK = "Review the finding with the asset owner and apply the vendor's or scanner's guidance."


def remediation_for(finding: Finding) -> str:
    title = finding.title.lower()
    for keyword, advice in BY_KEYWORD:
        if keyword in title:
            return advice
    if finding.cwe in BY_CWE:
        return BY_CWE[finding.cwe]
    return finding.solution or FALLBACK
