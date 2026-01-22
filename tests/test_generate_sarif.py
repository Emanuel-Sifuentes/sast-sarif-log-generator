"""
Unit tests for SARIF generator.

Tests SARIF structure validation without cloning real repositories.
"""

import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from generate_sarif import (
    SECURITY_RULES,
    VULNERABILITY_MESSAGES,
    build_sarif_report,
    create_dummy_file,
    discover_python_files,
    generate_findings,
)


class TestSecurityRules:
    """Tests for security rule definitions."""

    def test_minimum_rules_defined(self):
        """Should have at least 6 security rules defined."""
        assert len(SECURITY_RULES) >= 6

    def test_rules_have_required_fields(self):
        """Each rule should have required SARIF fields."""
        required_fields = ["id", "name", "shortDescription", "fullDescription", "helpUri"]

        for rule in SECURITY_RULES:
            for field in required_fields:
                assert field in rule, f"Rule {rule.get('id', 'unknown')} missing field: {field}"

    def test_rules_have_unique_ids(self):
        """All rule IDs should be unique."""
        rule_ids = [rule["id"] for rule in SECURITY_RULES]
        assert len(rule_ids) == len(set(rule_ids)), "Duplicate rule IDs found"

    def test_vulnerability_messages_exist_for_all_rules(self):
        """Each rule should have corresponding vulnerability messages."""
        for rule in SECURITY_RULES:
            rule_id = rule["id"]
            assert rule_id in VULNERABILITY_MESSAGES, f"No messages for rule: {rule_id}"
            assert len(VULNERABILITY_MESSAGES[rule_id]) > 0, f"Empty messages for rule: {rule_id}"


class TestDiscoverPythonFiles:
    """Tests for Python file discovery."""

    def test_discovers_python_files(self):
        """Should find .py files in directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create test Python files
            (Path(tmpdir) / "main.py").write_text("print('hello')")
            (Path(tmpdir) / "utils.py").write_text("def helper(): pass")
            (Path(tmpdir) / "subdir").mkdir()
            (Path(tmpdir) / "subdir" / "module.py").write_text("# module")

            files = discover_python_files(tmpdir)

            assert len(files) == 3
            paths = [f["path"] for f in files]
            assert "main.py" in paths
            assert "utils.py" in paths
            assert "subdir/module.py" in paths

    def test_returns_line_counts(self):
        """Should return accurate line counts for files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "test.py").write_text("line1\nline2\nline3\n")

            files = discover_python_files(tmpdir)

            assert len(files) == 1
            assert files[0]["line_count"] == 3

    def test_ignores_non_python_files(self):
        """Should not include non-.py files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "script.py").write_text("# python")
            (Path(tmpdir) / "readme.md").write_text("# readme")
            (Path(tmpdir) / "config.json").write_text("{}")

            files = discover_python_files(tmpdir)

            assert len(files) == 1
            assert files[0]["path"] == "script.py"

    def test_empty_directory_returns_empty_list(self):
        """Should return empty list for directory with no Python files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            files = discover_python_files(tmpdir)
            assert files == []


class TestCreateDummyFile:
    """Tests for dummy file creation."""

    def test_creates_dummy_python_file(self):
        """Should create a dummy .py file when called."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = create_dummy_file(tmpdir)

            assert len(result) == 1
            assert result[0]["path"] == "dummy_scan_target.py"
            assert (Path(tmpdir) / "dummy_scan_target.py").exists()

    def test_dummy_file_has_content(self):
        """Dummy file should have scannable content."""
        with tempfile.TemporaryDirectory() as tmpdir:
            create_dummy_file(tmpdir)

            content = (Path(tmpdir) / "dummy_scan_target.py").read_text()
            assert len(content) > 0
            assert "def" in content  # Should contain a function


class TestGenerateFindings:
    """Tests for finding generation."""

    def test_generates_specified_number_of_findings(self):
        """Should generate exact number of findings when specified."""
        files = [{"path": "test.py", "line_count": 50}]

        findings = generate_findings(files, num_findings=10)

        assert len(findings) == 10

    def test_generates_random_findings_in_range(self):
        """Should generate 5-30 findings when count not specified."""
        files = [{"path": "test.py", "line_count": 50}]

        # Run multiple times to test randomness
        for _ in range(10):
            findings = generate_findings(files, num_findings=None)
            assert 5 <= len(findings) <= 30

    def test_findings_have_required_sarif_fields(self):
        """Each finding should have required SARIF result fields."""
        files = [{"path": "test.py", "line_count": 50}]

        findings = generate_findings(files, num_findings=5)

        for finding in findings:
            assert "ruleId" in finding
            assert "level" in finding
            assert "message" in finding
            assert "text" in finding["message"]
            assert "locations" in finding
            assert len(finding["locations"]) > 0

    def test_findings_reference_valid_rules(self):
        """All findings should reference defined rule IDs."""
        files = [{"path": "test.py", "line_count": 50}]
        valid_rule_ids = {rule["id"] for rule in SECURITY_RULES}

        findings = generate_findings(files, num_findings=20)

        for finding in findings:
            assert finding["ruleId"] in valid_rule_ids

    def test_findings_reference_provided_files(self):
        """Findings should only reference files from the provided list."""
        files = [
            {"path": "app/main.py", "line_count": 100},
            {"path": "lib/utils.py", "line_count": 50},
        ]
        valid_paths = {f["path"] for f in files}

        findings = generate_findings(files, num_findings=15)

        for finding in findings:
            location = finding["locations"][0]["physicalLocation"]
            file_path = location["artifactLocation"]["uri"]
            assert file_path in valid_paths

    def test_line_numbers_within_file_bounds(self):
        """Line numbers should not exceed file line count."""
        files = [{"path": "small.py", "line_count": 10}]

        findings = generate_findings(files, num_findings=20)

        for finding in findings:
            location = finding["locations"][0]["physicalLocation"]
            line = location["region"]["startLine"]
            assert 1 <= line <= 10


class TestBuildSarifReport:
    """Tests for SARIF report structure."""

    def test_sarif_has_correct_version(self):
        """SARIF report should specify version 2.1.0."""
        report = build_sarif_report("https://github.com/test/repo", [])

        assert report["version"] == "2.1.0"

    def test_sarif_has_schema_reference(self):
        """SARIF report should include schema reference."""
        report = build_sarif_report("https://github.com/test/repo", [])

        assert "$schema" in report
        assert "sarif" in report["$schema"].lower()

    def test_sarif_has_runs_array(self):
        """SARIF report should have runs array with one run."""
        report = build_sarif_report("https://github.com/test/repo", [])

        assert "runs" in report
        assert isinstance(report["runs"], list)
        assert len(report["runs"]) == 1

    def test_sarif_run_has_tool_info(self):
        """SARIF run should include tool driver information."""
        report = build_sarif_report("https://github.com/test/repo", [])
        run = report["runs"][0]

        assert "tool" in run
        assert "driver" in run["tool"]
        assert "name" in run["tool"]["driver"]
        assert "version" in run["tool"]["driver"]
        assert "rules" in run["tool"]["driver"]

    def test_sarif_includes_results(self):
        """SARIF run should include provided findings as results."""
        findings = [
            {"ruleId": "SAST001", "message": {"text": "Test finding"}, "locations": []}
        ]
        report = build_sarif_report("https://github.com/test/repo", findings)
        run = report["runs"][0]

        assert "results" in run
        assert run["results"] == findings

    def test_sarif_includes_version_control_provenance(self):
        """SARIF should include repository URL in version control provenance."""
        repo_url = "https://github.com/test/repo"
        report = build_sarif_report(repo_url, [])
        run = report["runs"][0]

        assert "versionControlProvenance" in run
        assert len(run["versionControlProvenance"]) > 0
        assert run["versionControlProvenance"][0]["repositoryUri"] == repo_url

    def test_sarif_is_valid_json(self):
        """Generated SARIF should be valid JSON."""
        files = [{"path": "test.py", "line_count": 50}]
        findings = generate_findings(files, num_findings=10)
        report = build_sarif_report("https://github.com/test/repo", findings)

        # Should not raise
        json_str = json.dumps(report)
        parsed = json.loads(json_str)

        assert parsed == report
