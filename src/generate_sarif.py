#!/usr/bin/env python3
"""
SAST SARIF Generator

Clones a Git repository and generates dummy SAST findings in SARIF 2.1.0 format.
"""

import argparse
import json
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path

from git import Repo, GitCommandError


# Dummy security rules for synthetic findings
SECURITY_RULES = [
    {
        "id": "SAST001",
        "name": "sql-injection",
        "shortDescription": {"text": "SQL Injection Vulnerability"},
        "fullDescription": {"text": "User input is concatenated directly into SQL query without parameterization."},
        "helpUri": "https://owasp.org/www-community/attacks/SQL_Injection",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SAST002",
        "name": "hardcoded-credential",
        "shortDescription": {"text": "Hardcoded Credential Detected"},
        "fullDescription": {"text": "Sensitive credentials are hardcoded in the source code."},
        "helpUri": "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SAST003",
        "name": "command-injection",
        "shortDescription": {"text": "Command Injection Vulnerability"},
        "fullDescription": {"text": "User input is passed to shell command execution without sanitization."},
        "helpUri": "https://owasp.org/www-community/attacks/Command_Injection",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SAST004",
        "name": "path-traversal",
        "shortDescription": {"text": "Path Traversal Vulnerability"},
        "fullDescription": {"text": "User-controlled input is used in file path operations without validation."},
        "helpUri": "https://owasp.org/www-community/attacks/Path_Traversal",
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SAST005",
        "name": "insecure-deserialization",
        "shortDescription": {"text": "Insecure Deserialization"},
        "fullDescription": {"text": "Untrusted data is deserialized without validation, enabling code execution."},
        "helpUri": "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SAST006",
        "name": "weak-cryptography",
        "shortDescription": {"text": "Weak Cryptographic Algorithm"},
        "fullDescription": {"text": "Use of deprecated or weak cryptographic algorithm detected."},
        "helpUri": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/",
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "SAST007",
        "name": "xss-vulnerability",
        "shortDescription": {"text": "Cross-Site Scripting (XSS)"},
        "fullDescription": {"text": "User input is rendered in HTML output without proper encoding."},
        "helpUri": "https://owasp.org/www-community/attacks/xss/",
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SAST008",
        "name": "insecure-random",
        "shortDescription": {"text": "Insecure Random Number Generator"},
        "fullDescription": {"text": "Use of predictable random number generator for security-sensitive operations."},
        "helpUri": "https://owasp.org/www-community/vulnerabilities/Insecure_Randomness",
        "defaultConfiguration": {"level": "warning"},
    },
]

# Sample vulnerability messages for each rule
VULNERABILITY_MESSAGES = {
    "SAST001": [
        "SQL query constructed using string concatenation with user input",
        "Potential SQL injection in database query",
        "Unsanitized input used in raw SQL statement",
    ],
    "SAST002": [
        "Hardcoded API key detected in source code",
        "Password stored as plaintext string literal",
        "Secret token embedded in configuration",
    ],
    "SAST003": [
        "User input passed to os.system() without sanitization",
        "Subprocess call with shell=True and user-controlled input",
        "Potential command injection via eval() or exec()",
    ],
    "SAST004": [
        "File path constructed from user input without validation",
        "Potential directory traversal in file read operation",
        "Unsanitized path used in open() call",
    ],
    "SAST005": [
        "pickle.loads() called on untrusted data",
        "YAML load without safe_load may execute arbitrary code",
        "Deserialization of user-controlled data detected",
    ],
    "SAST006": [
        "MD5 hash used for security-sensitive operation",
        "DES encryption algorithm is deprecated",
        "SHA1 should not be used for cryptographic purposes",
    ],
    "SAST007": [
        "User input rendered in HTML without escaping",
        "Potential reflected XSS in template output",
        "innerHTML assignment with user-controlled data",
    ],
    "SAST008": [
        "random.random() used for generating security tokens",
        "Predictable seed used for random number generation",
        "Non-cryptographic PRNG used for sensitive operation",
    ],
}


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Generate dummy SAST findings in SARIF format for a Git repository"
    )
    parser.add_argument(
        "repo_url",
        help="Git repository URL to clone and scan"
    )
    parser.add_argument(
        "-o", "--output",
        default="findings.sarif",
        help="Output file path (default: findings.sarif)"
    )
    parser.add_argument(
        "-n", "--num-findings",
        type=int,
        default=None,
        help="Number of findings to generate (default: random 5-30)"
    )
    return parser.parse_args()


def clone_repository(repo_url, target_dir):
    """Clone a Git repository to the target directory."""
    print(f"Cloning repository: {repo_url}")
    try:
        Repo.clone_from(repo_url, target_dir, depth=1)
        print(f"Successfully cloned to: {target_dir}")
        return True
    except GitCommandError as e:
        print(f"Error cloning repository: {e}", file=sys.stderr)
        return False


def discover_python_files(repo_dir):
    """Find all Python files in the repository."""
    python_files = []
    repo_path = Path(repo_dir)

    for py_file in repo_path.rglob("*.py"):
        # Get path relative to repo root
        relative_path = py_file.relative_to(repo_path)
        # Count lines in file
        try:
            line_count = sum(1 for _ in py_file.open(encoding="utf-8", errors="ignore"))
        except Exception:
            line_count = 100  # Default if we can't read the file

        python_files.append({
            "path": str(relative_path).replace("\\", "/"),  # Normalize to forward slashes
            "line_count": max(line_count, 1)
        })

    return python_files


def create_dummy_file(repo_dir):
    """Create a dummy Python file if no Python files exist."""
    dummy_path = Path(repo_dir) / "dummy_scan_target.py"
    dummy_content = '''"""Dummy file created for SAST scanning."""

def example_function():
    password = "hardcoded_secret"  # Dummy vulnerability
    return password
'''
    dummy_path.write_text(dummy_content)
    print("No Python files found. Created dummy file for scanning.")
    return [{"path": "dummy_scan_target.py", "line_count": 7}]


def generate_findings(python_files, num_findings=None):
    """Generate random SAST findings for the discovered files."""
    if num_findings is None:
        num_findings = random.randint(5, 30)

    print(f"Generating {num_findings} findings across {len(python_files)} files")

    findings = []
    for _ in range(num_findings):
        # Pick a random rule and file
        rule = random.choice(SECURITY_RULES)
        file_info = random.choice(python_files)

        # Pick a random line within the file's actual line count
        max_line = min(file_info["line_count"], 100)
        line_number = random.randint(1, max(max_line, 1))

        # Pick a random message for this rule type
        message = random.choice(VULNERABILITY_MESSAGES[rule["id"]])

        finding = {
            "ruleId": rule["id"],
            "level": rule["defaultConfiguration"]["level"],
            "message": {
                "text": message
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": file_info["path"],
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": line_number,
                            "startColumn": 1,
                            "endLine": line_number,
                            "endColumn": 80
                        }
                    }
                }
            ]
        }
        findings.append(finding)

    return findings


def build_sarif_report(repo_url, findings):
    """Build a complete SARIF 2.1.0 report."""
    sarif_report = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DummySASTScanner",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/example/dummy-sast-scanner",
                        "rules": SECURITY_RULES
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "commandLine": f"generate_sarif.py {repo_url}"
                    }
                ],
                "results": findings,
                "versionControlProvenance": [
                    {
                        "repositoryUri": repo_url,
                        "branch": "main"
                    }
                ]
            }
        ]
    }
    return sarif_report


def main():
    args = parse_arguments()

    # Create temporary directory for cloning
    temp_dir = tempfile.mkdtemp(prefix="sast_scan_")

    try:
        # Clone the repository
        if not clone_repository(args.repo_url, temp_dir):
            sys.exit(1)

        # Discover Python files
        python_files = discover_python_files(temp_dir)

        # Create fallback if no Python files found
        if not python_files:
            python_files = create_dummy_file(temp_dir)
        else:
            print(f"Found {len(python_files)} Python files")

        # Generate findings
        findings = generate_findings(python_files, args.num_findings)

        # Build SARIF report
        sarif_report = build_sarif_report(args.repo_url, findings)

        # Write output
        output_path = Path(args.output)
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(sarif_report, f, indent=2)

        print(f"SARIF report written to: {output_path}")
        print(f"Total findings: {len(findings)}")

    finally:
        # Clean up temporary directory
        shutil.rmtree(temp_dir, ignore_errors=True)
        print("Cleaned up temporary files")


if __name__ == "__main__":
    main()
