"""
Integration tests for SAST SARIF Generator.

These tests clone real public repositories and validate the generated output.
Note: These tests require network access and may take longer to run.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

# Path to the generator script
GENERATOR_SCRIPT = Path(__file__).parent.parent / "src" / "generate_sarif.py"

# Public repositories for testing (small, stable repos)
TEST_REPOS = [
    "https://github.com/psf/requests",
    "https://github.com/pallets/flask",
]


@pytest.mark.integration
class TestEndToEndGeneration:
    """End-to-end integration tests."""

    @pytest.fixture
    def output_file(self):
        """Create a temporary output file path."""
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as f:
            yield f.name
        # Cleanup
        Path(f.name).unlink(missing_ok=True)

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_generates_sarif_for_public_repo(self, repo_url, output_file):
        """Should successfully generate SARIF for public repositories."""
        result = subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            text=True,
            timeout=120
        )

        assert result.returncode == 0, f"Generator failed: {result.stderr}"
        assert Path(output_file).exists(), "Output file not created"

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_sarif_output_is_valid_json(self, repo_url, output_file):
        """Generated SARIF should be valid JSON."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            data = json.load(f)  # Should not raise

        assert isinstance(data, dict)

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_sarif_has_correct_structure(self, repo_url, output_file):
        """Generated SARIF should conform to 2.1.0 structure."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        # Check top-level structure
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert "runs" in sarif
        assert len(sarif["runs"]) == 1

        # Check run structure
        run = sarif["runs"][0]
        assert "tool" in run
        assert "driver" in run["tool"]
        assert "results" in run

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_sarif_contains_findings(self, repo_url, output_file):
        """Generated SARIF should contain 5-30 findings by default."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        results = sarif["runs"][0]["results"]
        assert 5 <= len(results) <= 30, f"Expected 5-30 findings, got {len(results)}"

    def test_respects_num_findings_argument(self, output_file):
        """Should generate exact number of findings when -n is specified."""
        repo_url = TEST_REPOS[0]

        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file, "-n", "15"],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        results = sarif["runs"][0]["results"]
        assert len(results) == 15

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_file_paths_are_relative(self, repo_url, output_file):
        """File paths in findings should be relative (no absolute paths)."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        results = sarif["runs"][0]["results"]
        for result in results:
            for location in result.get("locations", []):
                uri = location["physicalLocation"]["artifactLocation"]["uri"]
                assert not uri.startswith("/"), f"Path should be relative: {uri}"
                assert not uri.startswith("C:"), f"Path should be relative: {uri}"
                assert ".." not in uri, f"Path should not contain '..': {uri}"

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_file_paths_end_with_py(self, repo_url, output_file):
        """All file paths should reference Python files."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        results = sarif["runs"][0]["results"]
        for result in results:
            for location in result.get("locations", []):
                uri = location["physicalLocation"]["artifactLocation"]["uri"]
                assert uri.endswith(".py"), f"Expected .py file, got: {uri}"

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_findings_have_valid_rule_ids(self, repo_url, output_file):
        """All findings should reference valid rule IDs."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        # Get defined rule IDs
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        valid_rule_ids = {rule["id"] for rule in rules}

        # Check all results reference valid rules
        results = sarif["runs"][0]["results"]
        for result in results:
            assert result["ruleId"] in valid_rule_ids, f"Invalid rule ID: {result['ruleId']}"

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_findings_have_line_numbers(self, repo_url, output_file):
        """All findings should have valid line numbers."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        results = sarif["runs"][0]["results"]
        for result in results:
            for location in result.get("locations", []):
                region = location["physicalLocation"]["region"]
                assert "startLine" in region
                assert region["startLine"] >= 1

    @pytest.mark.parametrize("repo_url", TEST_REPOS)
    def test_version_control_provenance_matches_input(self, repo_url, output_file):
        """Version control provenance should match input repository URL."""
        subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT), repo_url, "-o", output_file],
            capture_output=True,
            timeout=120
        )

        with open(output_file, "r") as f:
            sarif = json.load(f)

        vcp = sarif["runs"][0]["versionControlProvenance"]
        assert len(vcp) > 0
        assert vcp[0]["repositoryUri"] == repo_url


@pytest.mark.integration
class TestErrorHandling:
    """Integration tests for error scenarios."""

    def test_handles_invalid_repo_url(self):
        """Should exit with error for invalid repository URL."""
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as f:
            output_file = f.name

        result = subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT),
             "https://github.com/nonexistent/repo-that-does-not-exist-12345",
             "-o", output_file],
            capture_output=True,
            text=True,
            timeout=60
        )

        assert result.returncode != 0, "Should fail for nonexistent repo"

    def test_handles_non_git_url(self):
        """Should exit with error for non-git URLs."""
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as f:
            output_file = f.name

        result = subprocess.run(
            [sys.executable, str(GENERATOR_SCRIPT),
             "https://example.com/not-a-repo",
             "-o", output_file],
            capture_output=True,
            text=True,
            timeout=60
        )

        assert result.returncode != 0, "Should fail for non-git URL"


# Marker for running only integration tests
def pytest_configure(config):
    config.addinivalue_line(
        "markers", "integration: marks tests as integration tests (may require network)"
    )
