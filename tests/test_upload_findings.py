"""
Unit tests for SARIF uploader.

Tests upload functionality with mocked network responses.
"""

import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from upload_findings import (
    ENV_API_KEY,
    ENV_API_KEY_ID,
    ENV_API_URL,
    ENV_BRANCH,
    ENV_REPOSITORY_ID,
    MAX_FILE_SIZE_BYTES,
    build_upload_url,
    get_config,
    upload_to_cortex,
    validate_sarif_file,
)


class TestGetConfig:
    """Tests for configuration retrieval."""

    def test_gets_config_from_arguments(self):
        """Should use configuration from command-line arguments."""
        args = MagicMock()
        args.api_url = "https://api.example.com"
        args.api_key_id = "key-id-123"
        args.api_key = "key-secret-456"
        args.repository_id = "repo-789"
        args.branch = "main"

        config = get_config(args)

        assert config["api_url"] == "https://api.example.com"
        assert config["api_key_id"] == "key-id-123"
        assert config["api_key"] == "key-secret-456"
        assert config["repository_id"] == "repo-789"
        assert config["branch"] == "main"

    def test_gets_config_from_environment(self):
        """Should fall back to environment variables."""
        args = MagicMock()
        args.api_url = None
        args.api_key_id = None
        args.api_key = None
        args.repository_id = None
        args.branch = None

        with patch.dict("os.environ", {
            ENV_API_URL: "https://env.example.com",
            ENV_API_KEY_ID: "env-key-id",
            ENV_API_KEY: "env-key-secret",
            ENV_REPOSITORY_ID: "env-repo-id",
            ENV_BRANCH: "develop"
        }):
            config = get_config(args)

        assert config["api_url"] == "https://env.example.com"
        assert config["api_key_id"] == "env-key-id"
        assert config["api_key"] == "env-key-secret"
        assert config["repository_id"] == "env-repo-id"
        assert config["branch"] == "develop"

    def test_arguments_override_environment(self):
        """Command-line args should take precedence over environment."""
        args = MagicMock()
        args.api_url = "https://arg.example.com"
        args.api_key_id = "arg-key-id"
        args.api_key = "arg-key-secret"
        args.repository_id = "arg-repo-id"
        args.branch = "feature"

        with patch.dict("os.environ", {
            ENV_API_URL: "https://env.example.com",
            ENV_API_KEY_ID: "env-key-id",
            ENV_API_KEY: "env-key-secret",
            ENV_REPOSITORY_ID: "env-repo-id",
            ENV_BRANCH: "main"
        }):
            config = get_config(args)

        assert config["api_url"] == "https://arg.example.com"
        assert config["api_key_id"] == "arg-key-id"
        assert config["api_key"] == "arg-key-secret"
        assert config["repository_id"] == "arg-repo-id"
        assert config["branch"] == "feature"

    def test_returns_none_when_missing_required_fields(self):
        """Should return None when required fields are missing."""
        args = MagicMock()
        args.api_url = "https://api.example.com"
        args.api_key_id = None  # Missing
        args.api_key = "key"
        args.repository_id = "repo"
        args.branch = None

        with patch.dict("os.environ", {}, clear=True):
            config = get_config(args)

        assert config is None

    def test_returns_none_when_missing_repository_id(self):
        """Should return None when repository_id is missing."""
        args = MagicMock()
        args.api_url = "https://api.example.com"
        args.api_key_id = "key-id"
        args.api_key = "key"
        args.repository_id = None  # Missing
        args.branch = None

        with patch.dict("os.environ", {}, clear=True):
            config = get_config(args)

        assert config is None

    def test_branch_is_optional(self):
        """Branch should be optional."""
        args = MagicMock()
        args.api_url = "https://api.example.com"
        args.api_key_id = "key-id"
        args.api_key = "key"
        args.repository_id = "repo"
        args.branch = None

        with patch.dict("os.environ", {}, clear=True):
            config = get_config(args)

        assert config is not None
        assert config["branch"] is None


class TestBuildUploadUrl:
    """Tests for URL building with query parameters."""

    def test_adds_repository_id(self):
        """Should add repository_id query parameter."""
        url = build_upload_url("https://api.example.com/upload", "repo-123")
        assert "repository_id=repo-123" in url

    def test_adds_branch_when_provided(self):
        """Should add branch query parameter when provided."""
        url = build_upload_url("https://api.example.com/upload", "repo-123", "main")
        assert "repository_id=repo-123" in url
        assert "branch=main" in url

    def test_omits_branch_when_not_provided(self):
        """Should not add branch when not provided."""
        url = build_upload_url("https://api.example.com/upload", "repo-123", None)
        assert "branch=" not in url

    def test_preserves_existing_query_params(self):
        """Should preserve existing query parameters in URL."""
        url = build_upload_url("https://api.example.com/upload?existing=param", "repo-123")
        assert "existing=param" in url
        assert "repository_id=repo-123" in url


class TestValidateSarifFile:
    """Tests for SARIF file validation."""

    @pytest.fixture
    def valid_sarif(self):
        """Create a valid SARIF structure for testing."""
        return {
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "TestScanner",
                        "rules": [
                            {"id": "RULE001", "shortDescription": {"text": "Test rule"}}
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "RULE001",
                        "level": "error",
                        "message": {"text": "Test finding"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "test.py"},
                                "region": {"startLine": 10}
                            }
                        }]
                    }
                ]
            }]
        }

    def test_validates_valid_sarif_file(self, valid_sarif):
        """Should return parsed data for valid SARIF file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is not None
        assert result["version"] == "2.1.0"

    def test_returns_none_for_missing_file(self):
        """Should return None when file doesn't exist."""
        result = validate_sarif_file("/nonexistent/path/file.sarif")
        assert result is None

    def test_returns_none_for_empty_file(self):
        """Should return None for empty file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            f.flush()
            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_invalid_json(self):
        """Should return None for malformed JSON."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            f.write("{ invalid json }")
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_version(self):
        """Should return None when version field is missing."""
        sarif_data = {"runs": []}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(sarif_data, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_wrong_version(self):
        """Should return None when version is not 2.1.0."""
        sarif_data = {"version": "2.0.0", "runs": []}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(sarif_data, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_runs(self):
        """Should return None when runs field is missing."""
        sarif_data = {"version": "2.1.0"}

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(sarif_data, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_tool_name(self, valid_sarif):
        """Should return None when tool.driver.name is missing."""
        del valid_sarif["runs"][0]["tool"]["driver"]["name"]

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_rules(self, valid_sarif):
        """Should return None when rules are missing."""
        del valid_sarif["runs"][0]["tool"]["driver"]["rules"]

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_invalid_rule_reference(self, valid_sarif):
        """Should return None when result references undefined rule."""
        valid_sarif["runs"][0]["results"][0]["ruleId"] = "UNDEFINED_RULE"

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_message_text(self, valid_sarif):
        """Should return None when message.text is missing."""
        del valid_sarif["runs"][0]["results"][0]["message"]["text"]

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_missing_start_line(self, valid_sarif):
        """Should return None when region.startLine is missing."""
        del valid_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None

    def test_returns_none_for_invalid_level(self, valid_sarif):
        """Should return None when level has invalid value."""
        valid_sarif["runs"][0]["results"][0]["level"] = "critical"  # Invalid

        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(valid_sarif, f)
            f.flush()

            result = validate_sarif_file(f.name)

        assert result is None


class TestUploadToCortex:
    """Tests for Cortex upload with mocked HTTP responses."""

    @pytest.fixture
    def sample_config(self):
        """Sample configuration for testing."""
        return {
            "api_url": "https://api.example.com/upload",
            "api_key_id": "test-key-id",
            "api_key": "test-key-secret",
            "repository_id": "repo-123",
            "branch": "main"
        }

    @pytest.fixture
    def sample_sarif(self):
        """Sample SARIF data for testing."""
        return {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "TestScanner", "rules": []}},
                "results": []
            }]
        }

    def test_successful_upload_200(self, sample_config, sample_sarif):
        """Should return True on HTTP 200 response."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"status": "accepted"}

        with patch("requests.post", return_value=mock_response) as mock_post:
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is True
        mock_post.assert_called_once()

    def test_successful_upload_201(self, sample_config, sample_sarif):
        """Should return True on HTTP 201 response."""
        mock_response = MagicMock()
        mock_response.status_code = 201
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is True

    def test_sends_correct_auth_headers(self, sample_config, sample_sarif):
        """Should send Authorization and x-crtx-auth-id headers."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response) as mock_post:
            upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        call_kwargs = mock_post.call_args[1]
        assert "headers" in call_kwargs
        # Authorization gets the secret, x-crtx-auth-id gets the key ID (per curl example in docs)
        assert call_kwargs["headers"]["Authorization"] == "test-key-secret"
        assert call_kwargs["headers"]["x-crtx-auth-id"] == "test-key-id"

    def test_sends_json_content_type(self, sample_config, sample_sarif):
        """Should set Content-Type to application/json."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response) as mock_post:
            upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        call_kwargs = mock_post.call_args[1]
        assert call_kwargs["headers"]["Content-Type"] == "application/json"

    def test_includes_repository_id_in_url(self, sample_config, sample_sarif):
        """Should include repository_id in the URL."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response) as mock_post:
            upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        call_args = mock_post.call_args[0]
        assert "repository_id=repo-123" in call_args[0]

    def test_includes_branch_in_url(self, sample_config, sample_sarif):
        """Should include branch in the URL when provided."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response) as mock_post:
            upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        call_args = mock_post.call_args[0]
        assert "branch=main" in call_args[0]

    def test_handles_401_unauthorized(self, sample_config, sample_sarif):
        """Should return False on HTTP 401 response."""
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_response.text = "Unauthorized"

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_403_forbidden(self, sample_config, sample_sarif):
        """Should return False on HTTP 403 response."""
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_response.text = "Forbidden"

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_400_bad_request(self, sample_config, sample_sarif):
        """Should return False on HTTP 400 response."""
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.json.return_value = {"error": "Invalid SARIF format"}

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_404_not_found(self, sample_config, sample_sarif):
        """Should return False on HTTP 404 response."""
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_response.text = "Not Found"

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_500_server_error(self, sample_config, sample_sarif):
        """Should return False on HTTP 500 response."""
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.text = "Internal Server Error"

        with patch("requests.post", return_value=mock_response):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_timeout(self, sample_config, sample_sarif):
        """Should return False on request timeout."""
        with patch("requests.post", side_effect=requests.exceptions.Timeout()):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_handles_connection_error(self, sample_config, sample_sarif):
        """Should return False on connection error."""
        with patch("requests.post", side_effect=requests.exceptions.ConnectionError()):
            result = upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        assert result is False

    def test_sets_timeout(self, sample_config, sample_sarif):
        """Should set request timeout."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {}

        with patch("requests.post", return_value=mock_response) as mock_post:
            upload_to_cortex(sample_config, sample_sarif, "findings.sarif")

        call_kwargs = mock_post.call_args[1]
        assert "timeout" in call_kwargs
        assert call_kwargs["timeout"] > 0
