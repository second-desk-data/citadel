"""The defense report: every web check rolled into one plain
report, with the fix list ordered by the weakness list the FBI
published in FLASH-20261113-001.

That order is: hardcoded secrets first, then services that answer
with no authentication, then credential and token weaknesses,
then the source maps that hand over the code, then exposed agent
consoles, then the header hardening items. Patch level cannot be
proven by read only checks, so the report says so instead of
guessing.
"""

from __future__ import annotations

import datetime

from .checks import (api_surface_check, console_exposure_check,
                     header_check, secret_scan, sourcemap_check,
                     token_config_check)
from .fetch import fetch as _real_fetch

FBI_ORDER = {
    "secret_scan": 1,
    "api_surface_check": 2,
    "token_config_check": 3,
    "sourcemap_check": 4,
    "console_exposure_check": 5,
    "header_check": 6,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2,
                  "low": 3, "info": 4}

NOTES = [
    "Leaked credential checks need records only you hold. This "
    "tool does not query any outside breach service, so compare "
    "your account lists against your own records yourself.",
    "Patch level cannot be proven by read only checks. Version "
    "disclosure findings point at where to look; confirm patch "
    "levels on the host itself.",
    "Every check in this report ran with plain read only "
    "requests against the address you supplied. Run it only "
    "against systems you own or are authorized to test.",
]


def defense_report(target, token_or_config=None, fetch=_real_fetch):
    """Run all web checks against target and roll the findings
    into one ordered report. If token_or_config is supplied, the
    token inspection joins the report at its FBI order place."""
    results = [
        secret_scan(target, fetch=fetch),
        api_surface_check(target, fetch=fetch),
        sourcemap_check(target, fetch=fetch),
        console_exposure_check(target, fetch=fetch),
        header_check(target, fetch=fetch),
    ]
    if token_or_config:
        results.append(token_config_check(token_or_config))
    findings = []
    for result in results:
        findings.extend(result["findings"])
    findings.sort(key=lambda f: (
        FBI_ORDER.get(f["check"], 99),
        SEVERITY_ORDER.get(f["severity"], 99),
        f["title"]))
    counts = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(
            finding["severity"], 0) + 1
    return {
        "check": "defense_report",
        "target": target,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "summary": {"total_findings": len(findings),
                    "by_severity": counts},
        "findings": findings,
        "fix_list": [
            {"order": index + 1, "severity": f["severity"],
             "title": f["title"], "fix": f["fix"]}
            for index, f in enumerate(findings)
            if f["severity"] != "info"
        ],
        "details": {result["check"]: result["details"]
                    for result in results},
        "notes": NOTES,
    }
