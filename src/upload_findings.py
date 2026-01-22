#!/usr/bin/env python3
"""
SARIF Findings Uploader

Uploads SARIF findings to Cortex Cloud via the 3rd Party AppSec Collector API.
"""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlencode, urlparse, urlunparse

import requests


# Environment variable names
ENV_API_URL = "CORTEX_API_URL"
ENV_API_KEY_ID = "CORTEX_API_KEY_ID"
ENV_API_KEY = "CORTEX_API_KEY"
ENV_REPOSITORY_ID = "CORTEX_REPOSITORY_ID"
ENV_BRANCH = "CORTEX_BRANCH"

# Cortex Cloud file size limit (10 MB)
MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Upload SARIF findings to Cortex Cloud"
    )
    parser.add_argument(
        "-f", "--file",
        default="findings.sarif",
        help="Path to SARIF file (default: findings.sarif)"
    )
    parser.add_argument(
        "--api-url",
        default=None,
        help=f"Cortex API URL (or set {ENV_API_URL} environment variable)"
    )
    parser.add_argument(
        "--api-key-id",
        default=None,
        help=f"Cortex API Key ID (or set {ENV_API_KEY_ID} environment variable)"
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help=f"Cortex API Key/Secret (or set {ENV_API_KEY} environment variable)"
    )
    parser.add_argument(
        "--repository-id",
        default=None,
        help=f"Cortex Cloud Repository Asset ID (or set {ENV_REPOSITORY_ID} environment variable)"
    )
    parser.add_argument(
        "--branch",
        default=None,
        help=f"Repository branch name (optional, or set {ENV_BRANCH} environment variable)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate file and configuration without uploading"
    )
    return parser.parse_args()


def get_config(args):
    """Get API configuration from arguments or environment variables."""
    config = {
        "api_url": args.api_url or os.environ.get(ENV_API_URL),
        "api_key_id": args.api_key_id or os.environ.get(ENV_API_KEY_ID),
        "api_key": args.api_key or os.environ.get(ENV_API_KEY),
        "repository_id": args.repository_id or os.environ.get(ENV_REPOSITORY_ID),
        "branch": args.branch or os.environ.get(ENV_BRANCH),
    }

    # Check required fields
    missing = []
    if not config["api_url"]:
        missing.append(f"{ENV_API_URL} environment variable or --api-url argument")
    if not config["api_key_id"]:
        missing.append(f"{ENV_API_KEY_ID} environment variable or --api-key-id argument")
    if not config["api_key"]:
        missing.append(f"{ENV_API_KEY} environment variable or --api-key argument")
    if not config["repository_id"]:
        missing.append(f"{ENV_REPOSITORY_ID} environment variable or --repository-id argument")

    if missing:
        print("Error: Missing required configuration:", file=sys.stderr)
        for item in missing:
            print(f"  - {item}", file=sys.stderr)
        return None

    return config


def validate_sarif_file(file_path):
    """Validate that the SARIF file exists, is valid JSON, and meets size requirements."""
    path = Path(file_path)

    # Check file exists
    if not path.exists():
        print(f"Error: SARIF file not found: {file_path}", file=sys.stderr)
        return None

    # Check file is not empty
    file_size = path.stat().st_size
    if file_size == 0:
        print(f"Error: SARIF file is empty: {file_path}", file=sys.stderr)
        return None

    # Check file size limit (10 MB)
    if file_size > MAX_FILE_SIZE_BYTES:
        size_mb = file_size / (1024 * 1024)
        print(f"Error: SARIF file exceeds 10 MB limit: {size_mb:.2f} MB", file=sys.stderr)
        return None

    # Try to parse as JSON
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in SARIF file: {e}", file=sys.stderr)
        return None

    # Basic SARIF structure validation
    if "version" not in data:
        print("Error: SARIF file missing 'version' field", file=sys.stderr)
        return None

    if data.get("version") != "2.1.0":
        print(f"Error: SARIF version must be '2.1.0', got '{data.get('version')}'", file=sys.stderr)
        return None

    if "runs" not in data or not isinstance(data["runs"], list):
        print("Error: SARIF file missing or invalid 'runs' field", file=sys.stderr)
        return None

    # Validate mandatory fields per Cortex requirements
    for run_idx, run in enumerate(data["runs"]):
        # Check tool.driver.name
        tool_name = run.get("tool", {}).get("driver", {}).get("name")
        if not tool_name:
            print(f"Error: Run {run_idx} missing mandatory 'tool.driver.name' field", file=sys.stderr)
            return None

        # Check rules are defined
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        extension_rules = run.get("tool", {}).get("extensions", [{}])[0].get("rules", []) if run.get("tool", {}).get("extensions") else []
        if not rules and not extension_rules:
            print(f"Error: Run {run_idx} missing mandatory 'tool.driver.rules' or 'tool.extensions.rules'", file=sys.stderr)
            return None

        # Build set of valid rule IDs
        valid_rule_ids = {r.get("id") for r in rules}
        valid_rule_ids.update(r.get("id") for r in extension_rules)

        # Validate each result
        results = run.get("results", [])
        for result_idx, result in enumerate(results):
            # Check ruleId
            rule_id = result.get("ruleId")
            if not rule_id:
                print(f"Error: Run {run_idx}, Result {result_idx} missing mandatory 'ruleId'", file=sys.stderr)
                return None
            if rule_id not in valid_rule_ids:
                print(f"Error: Run {run_idx}, Result {result_idx} has ruleId '{rule_id}' not defined in rules", file=sys.stderr)
                return None

            # Check message.text
            message_text = result.get("message", {}).get("text")
            if not message_text:
                print(f"Error: Run {run_idx}, Result {result_idx} missing mandatory 'message.text'", file=sys.stderr)
                return None

            # Check locations
            locations = result.get("locations", [])
            if not locations:
                print(f"Error: Run {run_idx}, Result {result_idx} missing mandatory 'locations'", file=sys.stderr)
                return None

            for loc_idx, location in enumerate(locations):
                # Check artifactLocation.uri
                uri = location.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
                if not uri:
                    print(f"Error: Run {run_idx}, Result {result_idx}, Location {loc_idx} missing 'artifactLocation.uri'", file=sys.stderr)
                    return None

                # Check region.startLine
                start_line = location.get("physicalLocation", {}).get("region", {}).get("startLine")
                if start_line is None:
                    print(f"Error: Run {run_idx}, Result {result_idx}, Location {loc_idx} missing 'region.startLine'", file=sys.stderr)
                    return None

            # Validate level if present
            level = result.get("level")
            if level and level not in ("error", "warning", "note", "none"):
                print(f"Error: Run {run_idx}, Result {result_idx} has invalid level '{level}'. Must be error/warning/note/none", file=sys.stderr)
                return None

    # Count findings
    total_findings = sum(
        len(run.get("results", []))
        for run in data["runs"]
    )

    print(f"SARIF file validated: {file_path}")
    print(f"  Version: {data['version']}")
    print(f"  Runs: {len(data['runs'])}")
    print(f"  Total findings: {total_findings}")
    print(f"  File size: {file_size / 1024:.2f} KB")

    return data


def build_upload_url(base_url, repository_id, branch=None):
    """Build the full API URL with required query parameters."""
    # Parse the base URL
    parsed = urlparse(base_url)

    # Build query parameters
    params = {"repository_id": repository_id}
    if branch:
        params["branch"] = branch

    # Construct the full URL with query parameters
    query_string = urlencode(params)

    # Combine with existing query string if any
    if parsed.query:
        query_string = f"{parsed.query}&{query_string}"

    # Rebuild the URL
    full_url = urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        query_string,
        parsed.fragment
    ))

    return full_url


def upload_to_cortex(config, sarif_data, file_path):
    """Upload SARIF data to Cortex Cloud."""
    # Build headers per Cortex Cloud requirements
    # Note: Per curl example in docs - Authorization gets the secret, x-crtx-auth-id gets the key ID
    headers = {
        "Authorization": config["api_key"],
        "x-crtx-auth-id": config["api_key_id"],
        "Content-Type": "application/json",
        "Accept": "application/json"
    }

    # Build URL with query parameters
    upload_url = build_upload_url(
        config["api_url"],
        config["repository_id"],
        config.get("branch")
    )

    print(f"Uploading to Cortex Cloud...")
    print(f"  URL: {upload_url}")
    print(f"  Repository ID: {config['repository_id']}")
    if config.get("branch"):
        print(f"  Branch: {config['branch']}")

    try:
        response = requests.post(
            upload_url,
            headers=headers,
            json=sarif_data,
            timeout=60
        )

        # Handle response
        if response.status_code in (200, 201):
            print("Upload successful!")
            print(f"  Status: {response.status_code}")
            try:
                response_data = response.json()
                if response_data:
                    print(f"  Response: {json.dumps(response_data, indent=2)}")
            except json.JSONDecodeError:
                if response.text:
                    print(f"  Response: {response.text}")
            return True

        elif response.status_code == 401:
            print("Error: Authentication failed (401 Unauthorized)", file=sys.stderr)
            print("  Check your API Key ID and API Key are correct and not expired", file=sys.stderr)
            return False

        elif response.status_code == 403:
            print("Error: Access denied (403 Forbidden)", file=sys.stderr)
            print("  Check your API key has the required permissions (Instance Admin or AppSec Admin)", file=sys.stderr)
            return False

        elif response.status_code == 400:
            print("Error: Bad request (400)", file=sys.stderr)
            print("  The SARIF data may be malformed or missing required fields", file=sys.stderr)
            try:
                error_detail = response.json()
                print(f"  Details: {json.dumps(error_detail, indent=2)}", file=sys.stderr)
            except json.JSONDecodeError:
                if response.text:
                    print(f"  Details: {response.text}", file=sys.stderr)
            return False

        elif response.status_code == 404:
            print("Error: Not found (404)", file=sys.stderr)
            print("  Check that the repository_id exists in Cortex Cloud", file=sys.stderr)
            print("  The repository must be onboarded before uploading SARIF findings", file=sys.stderr)
            return False

        elif response.status_code >= 500:
            print(f"Error: Server error ({response.status_code})", file=sys.stderr)
            print("  Cortex Cloud may be experiencing issues. Try again later.", file=sys.stderr)
            return False

        else:
            print(f"Error: Unexpected response ({response.status_code})", file=sys.stderr)
            try:
                print(f"  Response: {response.text}", file=sys.stderr)
            except Exception:
                pass
            return False

    except requests.exceptions.Timeout:
        print("Error: Request timed out after 60 seconds", file=sys.stderr)
        return False

    except requests.exceptions.ConnectionError as e:
        print(f"Error: Connection failed: {e}", file=sys.stderr)
        print("  Check your network connection and API URL", file=sys.stderr)
        return False

    except requests.exceptions.RequestException as e:
        print(f"Error: Request failed: {e}", file=sys.stderr)
        return False


def main():
    args = parse_arguments()

    # Validate SARIF file first
    sarif_data = validate_sarif_file(args.file)
    if sarif_data is None:
        sys.exit(1)

    # Get configuration
    config = get_config(args)
    if config is None:
        sys.exit(1)

    # Dry run mode
    if args.dry_run:
        print("\nDry run mode - skipping upload")
        print(f"  API URL: {config['api_url']}")
        print(f"  Repository ID: {config['repository_id']}")
        if config.get("branch"):
            print(f"  Branch: {config['branch']}")
        print("  Credentials: configured")
        sys.exit(0)

    # Upload to Cortex
    success = upload_to_cortex(config, sarif_data, args.file)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
