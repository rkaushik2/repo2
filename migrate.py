#!/usr/bin/env python3
"""
UCD / IBM DevOps Deploy – Process Extractor
=============================================
Extracts all application processes, component processes, their steps,
properties, environment mappings, and resource/agent associations
via the REST API. Outputs a structured JSON file for archetype analysis.

Tested against IBM DevOps Deploy 8.0.0 (2023.12).
The REST surface is unchanged from UCD 6.x/7.x.

Usage:
    python ucd_process_extractor.py \
        --server https://ucd-server:8443 \
        --token  <auth-token> \
        [--user  admin] \
        [--output ucd_extract.json] \
        [--app   "My App Name"]          # optional: extract a single app
        [--tag   "migration-wave-1"]     # optional: filter by app tag
        [--verbose]

Auth:
    Prefer an auth token (Settings → Tokens in the UI).
    If using username/password, pass --user and --token <password>.
    With a token only, the implicit user is 'PasswordIsAuthToken'.
"""

import argparse
import json
import logging
import sys
import time
from typing import Any
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
)
log = logging.getLogger("ucd-extractor")

# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------
class UCDClient:
    """Thin wrapper around requests for UCD REST calls."""

    def __init__(self, base_url: str, user: str, password: str, verify_ssl: bool = False):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.auth = (user, password)
        self.session.verify = verify_ssl
        self.session.headers.update({"Accept": "application/json"})

        # Retry on transient errors
        retries = Retry(total=3, backoff_factor=1, status_forcelist=[502, 503, 504])
        self.session.mount("https://", HTTPAdapter(max_retries=retries))
        self.session.mount("http://", HTTPAdapter(max_retries=retries))

    def get(self, path: str) -> Any:
        url = f"{self.base_url}{path}"
        log.debug("GET %s", url)
        resp = self.session.get(url, timeout=60)
        resp.raise_for_status()
        if resp.text:
            return resp.json()
        return None

# ---------------------------------------------------------------------------
# Extraction logic
# ---------------------------------------------------------------------------

def extract_component_process_steps(client: UCDClient, process_id: str, process_version: int) -> dict:
    """Get the full process graph (steps, edges, metadata) for a component process."""
    try:
        return client.get(f"/rest/deploy/componentProcess/{process_id}/{process_version}")
    except Exception as e:
        log.warning("  Could not fetch steps for component process %s: %s", process_id, e)
        return {}


def extract_app_process_steps(client: UCDClient, process_id: str, process_version: int) -> dict:
    """Get the full process graph for an application process."""
    try:
        return client.get(f"/rest/deploy/applicationProcess/{process_id}/{process_version}")
    except Exception as e:
        log.warning("  Could not fetch steps for app process %s: %s", process_id, e)
        return {}


def extract_component(client: UCDClient, component: dict) -> dict:
    """Extract component-level detail: properties, processes + steps."""
    comp_id = component["id"]
    comp_name = component["name"]
    log.info("    Component: %s", comp_name)

    result = {
        "id": comp_id,
        "name": comp_name,
        "template": component.get("template", {}).get("name") if component.get("template") else None,
        "properties": [],
        "processes": [],
    }

    # Component properties
    try:
        result["properties"] = client.get(f"/cli/component/getProperties?component={quote(comp_id)}")
    except Exception as e:
        log.warning("      Failed to get component properties: %s", e)

    # Component processes and their steps
    try:
        processes = client.get(f"/rest/deploy/component/{comp_id}/processes/false") or []
    except Exception as e:
        log.warning("      Failed to list component processes: %s", e)
        processes = []

    for proc in processes:
        proc_detail = {
            "id": proc["id"],
            "name": proc["name"],
            "processType": proc.get("processType", "DEPLOY"),
            "version": proc.get("version", 1),
            "steps": {},
        }

        # The full process definition including steps/edges
        step_data = extract_component_process_steps(client, proc["id"], proc.get("version", 1))
        if step_data:
            # Extract the activity list (steps) and edges
            proc_detail["steps"] = _simplify_process_graph(step_data)

        # Process-level properties
        try:
            proc_props = client.get(
                f"/cli/componentProcess/info?component={quote(comp_id)}&componentProcess={quote(proc['name'])}"
            )
            proc_detail["processInfo"] = proc_props
        except Exception:
            pass

        result["processes"].append(proc_detail)

    return result


def _simplify_process_graph(raw: dict) -> dict:
    """
    Pull out the meaningful parts of a process graph response:
    - activities (the steps: plugin step name, command, properties)
    - edges (step ordering)
    - any embedded shell/batch/groovy scripts
    """
    simplified = {
        "processName": raw.get("name"),
        "processType": raw.get("processType"),
        "rootActivity": raw.get("rootActivity", {}).get("name") if raw.get("rootActivity") else None,
    }

    activities = []
    edges_raw = raw.get("rootActivity", {}).get("edges", [])

    def walk_activities(activity: dict):
        """Recursively walk the activity tree."""
        if not activity:
            return

        entry = {
            "name": activity.get("name"),
            "type": activity.get("type"),
            "pluginName": None,
            "commandName": None,
            "properties": {},
        }

        # Plugin step metadata
        if "commandName" in activity:
            entry["commandName"] = activity["commandName"]
        if "pluginName" in activity:
            entry["pluginName"] = activity["pluginName"]

        # Step properties (this is where shell scripts, paths, etc. live)
        if "properties" in activity:
            props = activity["properties"]
            if isinstance(props, dict):
                entry["properties"] = props
            elif isinstance(props, list):
                entry["properties"] = {p.get("name", f"prop_{i}"): p.get("value", "") for i, p in enumerate(props)}

        activities.append(entry)

        # Recurse into children (for graph/switch steps)
        for child in activity.get("children", []):
            walk_activities(child)

    root = raw.get("rootActivity", {})
    for child in root.get("children", []):
        walk_activities(child)

    simplified["activities"] = activities

    # Edges define execution order
    simplified["edges"] = [
        {"from": e.get("from", ""), "to": e.get("to", "")}
        for e in edges_raw
    ]

    return simplified


def extract_application(client: UCDClient, app: dict) -> dict:
    """Full extraction for one application."""
    app_id = app["id"]
    app_name = app["name"]
    log.info("  Application: %s", app_name)

    result = {
        "id": app_id,
        "name": app_name,
        "tags": [t.get("name", "") for t in app.get("tags", [])],
        "template": app.get("template", {}).get("name") if app.get("template") else None,
        "properties": [],
        "components": [],
        "applicationProcesses": [],
        "environments": [],
    }

    # ---- Application properties ----
    try:
        result["properties"] = client.get(f"/cli/application/getProperties?application={quote(app_id)}")
    except Exception as e:
        log.warning("    Failed to get app properties: %s", e)

    # ---- Components ----
    try:
        components = client.get(f"/rest/deploy/application/{app_id}/components") or []
    except Exception as e:
        log.warning("    Failed to list components: %s", e)
        components = []

    for comp in components:
        result["components"].append(extract_component(client, comp))

    # ---- Application processes ----
    try:
        app_processes = client.get(f"/rest/deploy/application/{app_id}/processes/false") or []
    except Exception as e:
        log.warning("    Failed to list app processes: %s", e)
        app_processes = []

    for proc in app_processes:
        proc_detail = {
            "id": proc["id"],
            "name": proc["name"],
            "version": proc.get("version", 1),
            "steps": {},
        }
        step_data = extract_app_process_steps(client, proc["id"], proc.get("version", 1))
        if step_data:
            proc_detail["steps"] = _simplify_process_graph(step_data)

        result["applicationProcesses"].append(proc_detail)

    # ---- Environments ----
    try:
        environments = client.get(f"/rest/deploy/application/{app_id}/environments/false") or []
    except Exception as e:
        log.warning("    Failed to list environments: %s", e)
        environments = []

    for env in environments:
        env_detail = {
            "id": env["id"],
            "name": env["name"],
            "requireApprovals": env.get("requireApprovals", False),
            "properties": [],
            "baseResources": [],
        }

        # Environment properties
        try:
            env_detail["properties"] = client.get(
                f"/cli/environment/getProperties?environment={quote(env['id'])}"
            )
        except Exception:
            pass

        # Base resources (agent → VM mapping)
        try:
            base_resources = client.get(
                f"/cli/environment/getBaseResources?environment={quote(env['id'])}"
            ) or []
            for res in base_resources:
                res_entry = {
                    "id": res.get("id"),
                    "name": res.get("name"),
                    "path": res.get("path"),
                    "agent": None,
                    "properties": [],
                }
                # Try to get the agent info from the resource
                if "agent" in res and res["agent"]:
                    res_entry["agent"] = {
                        "id": res["agent"].get("id"),
                        "name": res["agent"].get("name"),
                    }
                # Resource properties (deploy paths, service names, etc.)
                try:
                    res_entry["properties"] = client.get(
                        f"/cli/resource/getProperties?resource={quote(res['id'])}"
                    )
                except Exception:
                    pass
                env_detail["baseResources"].append(res_entry)
        except Exception:
            pass

        result["environments"].append(env_detail)

    return result


# ---------------------------------------------------------------------------
# Analysis helpers (post-extraction)
# ---------------------------------------------------------------------------

def generate_archetype_summary(data: list[dict]) -> dict:
    """
    Quick fingerprinting: for each component process, build a signature
    from its ordered plugin steps. Group identical signatures together
    to identify archetypes.
    """
    signatures: dict[str, list[str]] = {}  # signature → list of "app/component/process"

    for app in data:
        for comp in app.get("components", []):
            for proc in comp.get("processes", []):
                steps = proc.get("steps", {}).get("activities", [])
                # Build a fingerprint from plugin + command names
                sig_parts = []
                for step in steps:
                    plugin = step.get("pluginName") or "builtin"
                    command = step.get("commandName") or step.get("type") or "unknown"
                    sig_parts.append(f"{plugin}/{command}")

                signature = " → ".join(sig_parts) if sig_parts else "(empty)"
                qualified_name = f"{app['name']} / {comp['name']} / {proc['name']}"

                signatures.setdefault(signature, []).append(qualified_name)

    return signatures


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Extract UCD/DevOps Deploy processes for migration analysis")
    parser.add_argument("--server", "-s", required=True, help="UCD server URL (https://host:8443)")
    parser.add_argument("--token", "-t", required=True, help="Auth token or password")
    parser.add_argument("--user", "-u", default="PasswordIsAuthToken", help="Username (default: token auth)")
    parser.add_argument("--output", "-o", default="ucd_extract.json", help="Output JSON file")
    parser.add_argument("--app", default=None, help="Extract a single application by name")
    parser.add_argument("--tag", default=None, help="Filter applications by tag name")
    parser.add_argument("--verify-ssl", action="store_true", help="Verify SSL certificates")
    parser.add_argument("--verbose", "-v", action="store_true", help="Debug logging")
    args = parser.parse_args()

    if args.verbose:
        log.setLevel(logging.DEBUG)

    # Suppress SSL warnings when not verifying
    if not args.verify_ssl:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    client = UCDClient(args.server, args.user, args.token, verify_ssl=args.verify_ssl)

    # --- Fetch all applications ---
    log.info("Connecting to %s ...", args.server)
    applications = client.get("/cli/application") or []
    log.info("Found %d applications", len(applications))

    # --- Apply filters ---
    if args.app:
        applications = [a for a in applications if a["name"] == args.app]
        if not applications:
            log.error("Application '%s' not found", args.app)
            sys.exit(1)

    if args.tag:
        applications = [
            a for a in applications
            if any(t.get("name") == args.tag for t in a.get("tags", []))
        ]
        log.info("After tag filter '%s': %d applications", args.tag, len(applications))

    # --- Extract ---
    extracted = []
    total = len(applications)
    for i, app in enumerate(applications, 1):
        log.info("[%d/%d] Processing %s ...", i, total, app["name"])
        try:
            extracted.append(extract_application(client, app))
        except Exception as e:
            log.error("  FAILED to extract %s: %s", app["name"], e)
            extracted.append({"name": app["name"], "id": app["id"], "error": str(e)})

        # Be nice to the server
        if i % 10 == 0:
            time.sleep(1)

    # --- Archetype analysis ---
    log.info("Generating archetype signatures ...")
    archetypes = generate_archetype_summary(extracted)

    output = {
        "_meta": {
            "server": args.server,
            "extractedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "applicationCount": len(extracted),
        },
        "applications": extracted,
        "archetypeSignatures": {
            sig: {"count": len(apps), "examples": apps[:5]}
            for sig, apps in sorted(archetypes.items(), key=lambda x: -len(x[1]))
        },
    }

    # --- Write output ---
    with open(args.output, "w") as f:
        json.dump(output, f, indent=2, default=str)

    log.info("Wrote %s", args.output)
    log.info("")
    log.info("=== ARCHETYPE SUMMARY ===")
    for sig, apps in sorted(archetypes.items(), key=lambda x: -len(x[1])):
        log.info("  [%3d apps]  %s", len(apps), sig[:120])
    log.info("=========================")
    log.info("Done. Review %s for full details.", args.output)


if __name__ == "__main__":
    main()
