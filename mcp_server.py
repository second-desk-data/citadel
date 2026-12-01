#!/usr/bin/env python3
"""Second Desk Citadel: the combined security suite, one MCP
server, eighteen tools, one verdict.

REBUILD NOTE: this entry file was rebuilt on Dec 1, 2026, from
the surviving spec (the README tool tables, TEST-EVIDENCE.md,
and the component packages, which survive and are verified
byte identical to their standalone originals) after the
original was lost in the December 1 deletion sweeps, together
with tests/test_citadel.py. It is a rebuild, not a recovery of
the original file.

Citadel fuses the two Second Desk security engines. Trust is
the install gate: it verifies sealed capsules, audits MCP
config files, and scans downloaded packages before anything
runs. Bulwark is the surface audit: it checks a live site for
the weaknesses AI attack agents walk through. On top of the
two engines sit the layers neither one had alone: pinning,
which turns a checked folder into a watched folder by hashing
its tree into a manifest, and recheck, which reruns the
combined assessment and diffs it against the last one, naming
what got fixed, what is new, and what is still open.

Transport is MCP over stdio: newline delimited JSON-RPC 2.0,
implemented with the standard library only, the same pattern
the Bulwark package uses, so there is nothing to install.
Every tool is read only. The web tools send plain GET requests
with no payloads and no credentials, and they report a weakness
without using it. No tool ever prints a secret value: findings
name the kind of secret and where it sits, and stop there. Run
the suite only against systems you own or are authorized to
test.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from audits import (audit_mcp_config, audit_package,  # noqa: E402
                    build_trust_report, check_site)
from bulwark import mcp_server as _bulwark_server  # noqa: E402
from bulwark.errors import BulwarkError  # noqa: E402
from capsulekit.inspect import inspect_capsule  # noqa: E402
from capsulekit.model import CapsuleError  # noqa: E402
from capsulekit.verify import verify_capsule  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
VERSION = "1.0.0"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2,
                  "low": 3, "info": 4}


class CitadelError(Exception):
    """Raised for bad arguments and unusable inputs."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# The install gate, from Trust
# ---------------------------------------------------------------------------


def _capsule_inspect(args):
    try:
        return inspect_capsule(args["path"])
    except CapsuleError as exc:
        return {"error": "capsule_unreadable",
                "detail": "; ".join(exc.errors)}
    except (OSError, ValueError) as exc:
        return {"error": "capsule_unreadable", "detail": str(exc)}


def _capsule_verify(args):
    mode = args.get("mode", "full")
    if mode not in ("full", "static"):
        return {"error": "bad_mode",
                "detail": "mode must be 'full' or 'static'."}
    try:
        return verify_capsule(args["path"], mode=mode)
    except (OSError, ValueError) as exc:
        return {"error": "capsule_unreadable", "detail": str(exc)}


def _trust_report(args):
    try:
        return build_trust_report(args["path"])
    except CapsuleError as exc:
        return {"error": "capsule_unreadable",
                "detail": "; ".join(exc.errors)}
    except (OSError, ValueError) as exc:
        return {"error": "report_failed", "detail": str(exc)}


# ---------------------------------------------------------------------------
# Pin and watch, new in Citadel
# ---------------------------------------------------------------------------

PIN_FORMAT = "citadel-pin/1"
PIN_SKIP_DIRS = {".git", "__pycache__", "node_modules"}


def _tree_files(root):
    """Hash every file under root into {relpath: {sha256,
    size}}. Version control internals, bytecode caches, and
    dependency trees are skipped: they are not the tool being
    pinned."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in PIN_SKIP_DIRS)
        for filename in sorted(filenames):
            fpath = Path(dirpath) / filename
            rel = fpath.relative_to(root).as_posix()
            digest = hashlib.sha256()
            size = 0
            with open(fpath, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    digest.update(chunk)
                    size += len(chunk)
            files[rel] = {"sha256": digest.hexdigest(),
                          "size": size}
    return files


def _table_digest(files):
    """One digest over the manifest's own file table, so a hand
    edit anywhere in the table shows up as a mismatch."""
    digest = hashlib.sha256()
    for rel in sorted(files):
        entry = files[rel]
        digest.update(("%s\n%s\n%d\n" % (
            rel, entry["sha256"], entry["size"])).encode())
    return digest.hexdigest()


def _pin_signature(tree_digest):
    """HMAC over the tree digest when the operator's
    CITADEL_PIN_KEY is set; None otherwise. An unsigned
    manifest is self sealing, not signed: its digests catch a
    rewritten file table, but only the keyed form survives
    someone recomputing the whole manifest."""
    key = os.environ.get("CITADEL_PIN_KEY") or ""
    if not key:
        return None
    return hmac.new(key.encode(), tree_digest.encode(),
                    hashlib.sha256).hexdigest()


def pin_snapshot_impl(path, manifest_path=None):
    root = Path(os.path.expanduser(path))
    if not root.is_dir():
        raise CitadelError("no folder at %s" % path)
    files = _tree_files(root)
    digest = _table_digest(files)
    manifest = {
        "format": PIN_FORMAT,
        "root": str(root),
        "created_at": _now_iso(),
        "file_count": len(files),
        "files": files,
        "tree_digest": digest,
        "signature": _pin_signature(digest),
    }
    if manifest_path:
        out_path = Path(os.path.expanduser(manifest_path))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2) + "\n",
                            encoding="utf-8")
        manifest = dict(manifest)
        manifest["manifest_path"] = str(out_path)
    return manifest


def pin_verify_impl(path, manifest_path=None, manifest=None):
    root = Path(os.path.expanduser(path))
    if not root.is_dir():
        raise CitadelError("no folder at %s" % path)
    if manifest is None:
        if not manifest_path:
            raise CitadelError(
                "give a manifest_path or a manifest to verify "
                "against")
        try:
            manifest = json.loads(Path(
                os.path.expanduser(manifest_path)).read_text(
                    encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CitadelError("manifest could not be read: %s"
                               % exc)
    table = manifest.get("files")
    if not isinstance(table, dict):
        raise CitadelError("manifest holds no file table")
    tree_digest_matches = (
        _table_digest(table) == manifest.get("tree_digest"))
    signature = manifest.get("signature")
    if signature:
        expected = _pin_signature(manifest.get("tree_digest",
                                               ""))
        signature_matches = bool(expected) and hmac.compare_digest(
            expected, signature)
    else:
        signature_matches = True
    current = _tree_files(root)
    added = sorted(set(current) - set(table))
    removed = sorted(set(table) - set(current))
    changed = sorted(
        rel for rel in set(table) & set(current)
        if table[rel].get("sha256") != current[rel]["sha256"])
    unchanged_count = len(
        (set(table) & set(current)) - set(changed))
    if not tree_digest_matches or not signature_matches:
        status = "MANIFEST_NOT_TRUSTED"
    elif added or removed or changed:
        status = "CHANGED"
    else:
        status = "INTACT"
    return {"status": status,
            "root": str(root),
            "added": added,
            "removed": removed,
            "changed": changed,
            "unchanged_count": unchanged_count,
            "tree_digest_matches": tree_digest_matches,
            "signature_matches": signature_matches,
            "signed": bool(signature)}


# ---------------------------------------------------------------------------
# Canary status, new in Citadel
# ---------------------------------------------------------------------------


def canary_status_impl(log_path):
    path = Path(os.path.expanduser(log_path))
    if not path.is_file():
        return {"log_path": str(path),
                "log_found": False,
                "total_touches": 0,
                "distinct_decoys_touched": 0,
                "decoys": [],
                "note": ("No canary alert log at that path, "
                         "so there is nothing to fold: no "
                         "touches are recorded.")}
    decoys = {}
    total = 0
    unreadable = 0
    for line in path.read_text(encoding="utf-8",
                               errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            unreadable += 1
            continue
        if not isinstance(record, dict):
            unreadable += 1
            continue
        total += 1
        key = (record.get("decoy_id") or record.get("route")
               or "unknown")
        entry = decoys.setdefault(key, {
            "decoy": key, "touches": 0, "first_seen": None,
            "last_seen": None, "sources": set(), "types": set()})
        entry["touches"] += 1
        when = record.get("time")
        if when:
            if entry["first_seen"] is None \
                    or when < entry["first_seen"]:
                entry["first_seen"] = when
            if entry["last_seen"] is None \
                    or when > entry["last_seen"]:
                entry["last_seen"] = when
        if record.get("source"):
            entry["sources"].add(record["source"])
        if record.get("type"):
            entry["types"].add(record["type"])
    folded = []
    for key in sorted(decoys):
        entry = decoys[key]
        folded.append({
            "decoy": entry["decoy"],
            "touches": entry["touches"],
            "first_seen": entry["first_seen"],
            "last_seen": entry["last_seen"],
            "sources": sorted(entry["sources"]),
            "types": sorted(entry["types"]),
        })
    out = {"log_path": str(path),
           "log_found": True,
           "total_touches": total,
           "distinct_decoys_touched": len(folded),
           "decoys": folded,
           "note": ("Touches are folded from the alert log "
                    "the canary listener writes. A touch "
                    "means a decoy value or route was used, "
                    "which only happens when someone took "
                    "the bait.")}
    if unreadable:
        out["unreadable_lines"] = unreadable
    return out


# ---------------------------------------------------------------------------
# The combined assessment, and recheck on top of it
# ---------------------------------------------------------------------------


def _finding(layer, check, severity, title):
    return {"layer": layer, "check": check,
            "severity": severity, "title": title}


def _package_findings(folder):
    """Fold one package audit into combined findings. The
    audit's own lists become findings with the titles the
    recheck diff keys on."""
    report = audit_package(folder)
    if "error" in report:
        raise CitadelError("package audit failed: %s"
                           % report.get("detail", report["error"]))
    findings = []
    for item in report["secret_shaped_strings"]:
        findings.append(_finding(
            "install_gate", "package_audit", "high",
            "Secret shaped string: %s in %s line %d"
            % (item["kind"], item["file"], item["line"])))
    for name in report["install_scripts"]:
        findings.append(_finding(
            "install_gate", "package_audit", "medium",
            "Install or setup script: %s" % name))
    for item in report["network_code"]:
        findings.append(_finding(
            "install_gate", "package_audit", "medium",
            "Code opens network connections: %s line %d (%s)"
            % (item["file"], item["line"], item["pattern"])))
    for name in report["executables"]:
        findings.append(_finding(
            "install_gate", "package_audit", "low",
            "Executable file in the package: %s" % name))
    return findings, report


def _config_findings(config):
    report = audit_mcp_config(config)
    if "error" in report:
        raise CitadelError("config audit failed: %s"
                           % report.get("detail", report["error"]))
    findings = []
    for server in report.get("servers", []):
        for item in server.get("findings", []):
            findings.append(_finding(
                "install_gate", "mcp_config_audit",
                item["severity"], item["detail"]))
    return findings, report


def run_assessment(folder=None, site=None, config=None,
                   pin_manifest=None, canary_log=None):
    """Run every applicable layer once and fold the findings
    into one combined verdict. This is the engine under both
    full_assessment and recheck."""
    if not folder and not site and not config:
        raise CitadelError(
            "give at least one of folder, site, or config")
    findings = []
    layers_run = []
    sections = {}
    if folder or config:
        layers_run.append("install_gate")
        if folder:
            found, report = _package_findings(folder)
            findings.extend(found)
            sections["package_audit"] = report
        if config:
            found, report = _config_findings(config)
            findings.extend(found)
            sections["mcp_config_audit"] = report
    if site:
        layers_run.append("surface")
        bulwark = _bulwark_server.Server()
        report = bulwark.call("defense_report", {"target": site})
        sections["defense_report"] = report
        for item in report["findings"]:
            findings.append(_finding(
                "surface", item["check"], item["severity"],
                item["title"]))
    if pin_manifest and folder:
        layers_run.append("pin")
        pin = pin_verify_impl(folder, manifest_path=pin_manifest)
        sections["pin"] = pin
        if pin["status"] == "MANIFEST_NOT_TRUSTED":
            findings.append(_finding(
                "pin", "pin_verify", "high",
                "Pin manifest failed its own integrity "
                "checks: it may have been edited to bless a "
                "changed tree."))
        else:
            for rel in pin["changed"]:
                findings.append(_finding(
                    "pin", "pin_verify", "medium",
                    "Pinned file changed since the pin: %s" % rel))
            for rel in pin["removed"]:
                findings.append(_finding(
                    "pin", "pin_verify", "medium",
                    "Pinned file removed since the pin: %s" % rel))
            for rel in pin["added"]:
                findings.append(_finding(
                    "pin", "pin_verify", "low",
                    "File added since the pin: %s" % rel))
    if canary_log:
        layers_run.append("canary")
        status = canary_status_impl(canary_log)
        sections["canary"] = status
        if status["total_touches"]:
            findings.append(_finding(
                "canary", "canary_status", "critical",
                "Canary alert log records %d touch(es) on "
                "%d decoy(s): a decoy was used or visited."
                % (status["total_touches"],
                   status["distinct_decoys_touched"])))
    findings.sort(key=lambda f: (
        SEVERITY_ORDER.get(f["severity"], 99), f["layer"],
        f["check"], f["title"]))
    by_severity = {}
    for item in findings:
        by_severity[item["severity"]] = by_severity.get(
            item["severity"], 0) + 1
    if any(f["severity"] in ("critical", "high")
           for f in findings):
        verdict_level = "action_needed"
        verdict = ("Concerns found. Read the findings before "
                   "you rely on this target.")
    elif findings:
        verdict_level = "review"
        verdict = ("Findings to review before you rely on "
                   "this target. Nothing here is high "
                   "severity, but read the list.")
    else:
        verdict_level = "clear"
        verdict = ("No concerns found by the checks that "
                   "ran. A clear pass is not a promise that "
                   "a target is safe.")
    return {"verdict": verdict,
            "verdict_level": verdict_level,
            "layers_run": layers_run,
            "targets": {"folder": folder, "site": site,
                        "config": config},
            "summary": {"total_findings": len(findings),
                        "by_severity": by_severity},
            "findings": findings,
            "sections": sections}


def full_assessment_impl(args):
    return run_assessment(
        folder=args.get("folder"), site=args.get("site"),
        config=args.get("config"),
        pin_manifest=args.get("pin_manifest"),
        canary_log=args.get("canary_log"))


def _finding_key(finding):
    return (finding["layer"], finding["check"], finding["title"])


def recheck_impl(args):
    reports_dir = Path(os.path.expanduser(
        args["reports_folder"]))
    reports_dir.mkdir(parents=True, exist_ok=True)
    assessment = run_assessment(
        folder=args.get("folder"), site=args.get("site"),
        config=args.get("config"),
        pin_manifest=args.get("pin_manifest"),
        canary_log=args.get("canary_log"))
    target = assessment["targets"]
    key = hashlib.sha256(json.dumps(
        {"folder": target["folder"], "site": target["site"],
         "config": target["config"]},
        sort_keys=True).encode()).hexdigest()[:16]
    report_path = reports_dir / ("citadel-recheck-%s.json" % key)
    previous = None
    if report_path.is_file():
        try:
            previous = json.loads(report_path.read_text(
                encoding="utf-8"))
        except (OSError, ValueError):
            previous = None
    record = {"target": target,
              "saved_at": _now_iso(),
              "verdict": assessment["verdict"],
              "verdict_level": assessment["verdict_level"],
              "layers_run": assessment["layers_run"],
              "summary": assessment["summary"],
              "findings": assessment["findings"]}
    current_by_key = {_finding_key(f): f
                      for f in assessment["findings"]}
    if previous is None:
        diff = {"fixed": [], "new": list(assessment["findings"]),
                "still_open": []}
        first_run = True
    else:
        previous_by_key = {_finding_key(f): f
                           for f in previous.get("findings", [])}
        diff = {
            "fixed": [previous_by_key[k] for k in sorted(
                set(previous_by_key) - set(current_by_key))],
            "new": [current_by_key[k] for k in sorted(
                set(current_by_key) - set(previous_by_key))],
            "still_open": [current_by_key[k] for k in sorted(
                set(current_by_key) & set(previous_by_key))],
        }
        first_run = False
    report_path.write_text(json.dumps(record, indent=2) + "\n",
                           encoding="utf-8")
    return {"first_run": first_run,
            "target": target,
            "verdict": assessment["verdict"],
            "verdict_level": assessment["verdict_level"],
            "layers_run": assessment["layers_run"],
            "total_findings": len(assessment["findings"]),
            "findings": assessment["findings"],
            "diff": diff,
            "diff_counts": {name: len(items)
                            for name, items in diff.items()},
            "report_path": str(report_path),
            "previous_report_at": (previous or {}).get(
                "saved_at")}


# ---------------------------------------------------------------------------
# Tool table and dispatch
# ---------------------------------------------------------------------------

_PATH_SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string",
                 "description": "Path to the folder or file "
                                "to check."}},
    "required": ["path"],
}

TOOLS = [
    {
        "name": "capsule_inspect",
        "description": (
            "Read a sealed capsule's self description: "
            "identity, exact purpose statements, capabilities, "
            "interfaces, requirements, provenance, the proof "
            "checks it bundles, and its file inventory. "
            "Executes nothing and hashes nothing."),
        "inputSchema": _PATH_SCHEMA,
    },
    {
        "name": "capsule_verify",
        "description": (
            "Verify a capsule: validate its manifest "
            "structure, recompute its content hashes and "
            "manifest digest, and in full mode re run its "
            "bundled proof checks in separate processes. "
            "Verdict: VERIFIED, FAILED, or INVALID. Use "
            "static mode for a capsule from a source you do "
            "not trust yet."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA["properties"]["path"],
                "mode": {"type": "string",
                         "description": "'full' (default) or "
                                        "'static'."}},
            "required": ["path"],
        },
    },
    {
        "name": "mcp_config_audit",
        "description": (
            "Audit an MCP client config file: commands that "
            "do not resolve, argument paths that do not "
            "exist, env values that look like secrets stored "
            "as plain text (the key is named, the value is "
            "never shown), entries that start through a "
            "shell, and arguments that hand a server the "
            "whole drive. Nothing named in the config is "
            "run."),
        "inputSchema": _PATH_SCHEMA,
    },
    {
        "name": "package_audit",
        "description": (
            "Scan a local folder before you install or run "
            "what is in it: executable files, install and "
            "setup scripts, code that opens network "
            "connections with file and line, and secret "
            "shaped strings with the kind of secret and "
            "where it sits. Secret values are never read "
            "out. Nothing in the folder is executed."),
        "inputSchema": _PATH_SCHEMA,
    },
    {
        "name": "site_security_check",
        "description": (
            "One light pass over a site you own or are "
            "authorized to test: which standard security "
            "headers are present and which are missing, TLS "
            "certificate facts on https sites, server and "
            "generator version signals, and the status codes "
            "of a few well known exposure paths. Status "
            "codes and header facts only."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string",
                        "description": "Full URL, starting "
                                       "with http:// or "
                                       "https://."}},
            "required": ["url"],
        },
    },
    {
        "name": "trust_report",
        "description": (
            "One verdict on a folder: the package audit, "
            "plus the capsule inspection and a static "
            "verification when the folder holds a capsule "
            "manifest, as a headline, the grouped concerns, "
            "and the full findings behind them."),
        "inputSchema": _PATH_SCHEMA,
    },
]

# The surface audit tools are Bulwark's own table, unchanged.
TOOLS.extend(_bulwark_server.TOOLS)

TOOLS.extend([
    {
        "name": "pin_snapshot",
        "description": (
            "Hash every file in a folder tree into a pin "
            "manifest you keep: a file table with a digest "
            "over the table, and an HMAC signature over it "
            "when CITADEL_PIN_KEY is set in the "
            "environment. Returns the manifest; pass "
            "manifest_path to also write it to a file, "
            "somewhere the pinned tool cannot rewrite."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA["properties"]["path"],
                "manifest_path": {
                    "type": "string",
                    "description": "Optional file to write "
                                   "the manifest to."}},
            "required": ["path"],
        },
    },
    {
        "name": "pin_verify",
        "description": (
            "Compare a folder tree against a pin manifest. "
            "First the manifest is checked against its own "
            "digests and signature; a manifest that fails "
            "is MANIFEST_NOT_TRUSTED and blesses nothing. "
            "Then every added, removed, and changed file "
            "is named, or the tree reports INTACT."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH_SCHEMA["properties"]["path"],
                "manifest_path": {
                    "type": "string",
                    "description": "Path to the pin "
                                   "manifest file."}},
            "required": ["path", "manifest_path"],
        },
    },
    {
        "name": "canary_status",
        "description": (
            "Read a Bulwark canary alert log and fold the "
            "touches: how many in total, which decoys, "
            "when first and last, and from where. A "
            "missing log reports log_found false and zero "
            "touches, in plain words."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_path": {"type": "string",
                             "description": "Path to the "
                                            "canary alert "
                                            "log (JSON "
                                            "lines)."}},
            "required": ["log_path"],
        },
    },
    {
        "name": "recheck",
        "description": (
            "Run the combined assessment on a folder, a "
            "site, a config, or any combination, save the "
            "report with a timestamp in reports_folder, "
            "and diff it against the previous report for "
            "the same target: fixed, new, and still open, "
            "each one named. Call it with the same target "
            "and the same reports folder on a rhythm."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "reports_folder": {
                    "type": "string",
                    "description": "Folder holding the "
                                   "saved recheck reports."},
                "folder": {"type": "string",
                           "description": "Optional package "
                                          "folder for the "
                                          "install gate."},
                "site": {"type": "string",
                         "description": "Optional site URL "
                                        "for the surface "
                                        "audit."},
                "config": {"type": "string",
                           "description": "Optional MCP "
                                          "config file for "
                                          "the install gate."},
                "pin_manifest": {
                    "type": "string",
                    "description": "Optional pin manifest "
                                   "to verify the folder "
                                   "against."},
                "canary_log": {
                    "type": "string",
                    "description": "Optional canary alert "
                                   "log to fold in."}},
            "required": ["reports_folder"],
        },
    },
    {
        "name": "full_assessment",
        "description": (
            "The master tool. Give it a folder, a site, a "
            "config, or any combination, plus an optional "
            "pin manifest and canary log, and it runs "
            "every applicable layer and ends in one "
            "combined verdict: every finding named, "
            "counted by severity, and grouped by the "
            "layer that found it."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "folder": {"type": "string",
                           "description": "Optional package "
                                          "folder for the "
                                          "install gate."},
                "site": {"type": "string",
                         "description": "Optional site URL "
                                        "for the surface "
                                        "audit."},
                "config": {"type": "string",
                           "description": "Optional MCP "
                                          "config file for "
                                          "the install gate."},
                "pin_manifest": {
                    "type": "string",
                    "description": "Optional pin manifest "
                                   "to verify the folder "
                                   "against."},
                "canary_log": {
                    "type": "string",
                    "description": "Optional canary alert "
                                   "log to fold in."}},
            "required": [],
        },
    },
])

_BULWARK_TOOLS = {tool["name"] for tool in _bulwark_server.TOOLS}

_DISPATCH = {
    "capsule_inspect": _capsule_inspect,
    "capsule_verify": _capsule_verify,
    "mcp_config_audit": lambda a: audit_mcp_config(a["path"]),
    "package_audit": lambda a: audit_package(a["path"]),
    "site_security_check": lambda a: check_site(a["url"]),
    "trust_report": _trust_report,
    "pin_snapshot": lambda a: pin_snapshot_impl(
        a["path"], a.get("manifest_path")),
    "pin_verify": lambda a: pin_verify_impl(
        a["path"], manifest_path=a.get("manifest_path")),
    "canary_status": lambda a: canary_status_impl(a["log_path"]),
    "recheck": recheck_impl,
    "full_assessment": full_assessment_impl,
}


class Server:
    """Tool dispatch, separated from the transport so tests
    can call tools directly."""

    def __init__(self):
        self._bulwark = _bulwark_server.Server()

    def call(self, name, arguments):
        arguments = arguments or {}
        if name in _BULWARK_TOOLS:
            try:
                return self._bulwark.call(name, arguments)
            except BulwarkError as exc:
                raise CitadelError(exc.message)
        handler = _DISPATCH.get(name)
        if handler is None:
            raise CitadelError("unknown tool: %s" % name)
        for tool in TOOLS:
            if tool["name"] == name:
                for required in tool["inputSchema"].get(
                        "required", []):
                    value = arguments.get(required)
                    if not isinstance(value, str) \
                            or not value.strip():
                        raise CitadelError(
                            "argument '%s' (string) is required"
                            % required)
        try:
            return handler(arguments)
        except CitadelError:
            raise
        except ValueError as exc:
            raise CitadelError(str(exc))


def _tool_result(payload, is_error=False):
    return {"content": [{"type": "text",
                          "text": json.dumps(payload, indent=2)}],
            "isError": is_error}


def handle_message(message, server=None):
    """One JSON-RPC message in, one response out (None for
    notifications)."""
    if server is None:
        server = Server()
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600,
                          "message": "invalid request"}}
    method = message.get("method")
    msg_id = message.get("id")
    if method is None:
        return None
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "citadel",
                           "version": VERSION},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            payload = server.call(name, arguments)
            result = _tool_result(payload)
        except CitadelError as exc:
            result = _tool_result({"error": exc.message},
                                  is_error=True)
        except Exception as exc:  # keep the transport alive
            result = _tool_result({"error": str(exc)},
                                  is_error=True)
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601,
                          "message": "method not found: %s" % method}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


# Short alias matching the naming used by our other kits.
handle = handle_message


def serve_stdio(in_stream=None, out_stream=None):
    in_stream = in_stream or sys.stdin
    out_stream = out_stream or sys.stdout
    server = Server()
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        response = handle_message(message, server)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()


def main():
    print("Second Desk Citadel MCP server: %d tools, "
          "transport=stdio" % len(TOOLS), file=sys.stderr)
    serve_stdio()


if __name__ == "__main__":
    main()
