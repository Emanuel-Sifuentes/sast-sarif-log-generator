# SAST SARIF Findings Generator

A cloud-based utility that generates synthetic Static Application Security Testing (SAST) findings in SARIF format and uploads them to Palo Alto Networks Cortex Cloud.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Project Structure](#project-structure)
- [Deployment Guide](#deployment-guide)
  - [1. Local Development Setup](#1-local-development-setup)
  - [2. AWS Infrastructure Deployment](#2-aws-infrastructure-deployment)
  - [3. EC2 Instance Configuration](#3-ec2-instance-configuration)
- [Cortex Cloud Integration](#cortex-cloud-integration)
  - [1. Onboard Repository to Cortex Cloud](#1-onboard-repository-to-cortex-cloud)
  - [2. Configure the 3rd Party AppSec Collector](#2-configure-the-3rd-party-appsec-collector)
  - [3. Configure Environment Variables](#3-configure-environment-variables)
- [Usage](#usage)
  - [Running the Scanner](#running-the-scanner)
  - [Command-Line Options](#command-line-options)
- [SARIF Output Format](#sarif-output-format)
- [Security Rules](#security-rules)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Reference Resources](#reference-resources)

---

## Overview

This tool acts as a "shim" scanner that:

1. **Clones** a target Git repository
2. **Discovers** Python files in the codebase
3. **Generates** synthetic SAST findings mapped to real file paths
4. **Outputs** results in SARIF 2.1.0 format (industry standard)
5. **Uploads** findings to Cortex Cloud via the 3rd Party AppSec Collector API

This is useful for:
- Testing Cortex Cloud AppSec integrations
- Demonstrating SARIF ingestion workflows
- Validating security policies and alerting
- Training and educational purposes

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                               AWS Cloud                                  │
│                                                                          │
│  ┌────────────────────────────────────────────────────────────────────┐  │
│  │                          EC2 Instance                              │  │
│  │                                                                    │  │
│  │   ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐     │  │
│  │   │ run_scan.sh  │───>│ generate_    │───>│ upload_          │     │  │
│  │   │ (orchestr.)  │    │ sarif.py     │    │ findings.py      │     │  │
│  │   └──────────────┘    └──────┬───────┘    └────────┬─────────┘     │  │
│  │                              │                     │               │  │
│  │                              ▼                     ▼               │  │
│  │                       ┌─────────────┐        ┌─────────────┐       │  │
│  │                       │ Clone Repo  │        │ HTTPS POST  │       │  │
│  │                       │ (GitHub/    │        │ to Cortex   │       │  │
│  │                       │  GitLab)    │        │ Cloud API   │       │  │
│  │                       └─────────────┘        └──────┬──────┘       │  │
│  │                                                     │              │  │
│  └─────────────────────────────────────────────────────┼──────────────┘  │
│                                                        │                 │
│  ┌─────────────────────────────────────────────────────┼──────────────┐  │
│  │  Security Group                                     │              │  │
│  │    • Egress: All (0.0.0.0/0)                        │              │  │
│  │    • Ingress: SSH (22) restricted to your IP        │              │  │
│  └─────────────────────────────────────────────────────┼──────────────┘  │
│                                                        │                 │
└────────────────────────────────────────────────────────┼─────────────────┘
                                                         │
                                                         │ HTTPS (443)
                                                         ▼
                          ┌─────────────────────────────────────────────┐
                          │              Cortex Cloud                   │
                          │                                             │
                          │  ┌────────────────────────────────────────┐ │
                          │  │      3rd Party AppSec Collector        │ │
                          │  │                                        │ │
                          │  │   • Ingests SARIF 2.1.0 files          │ │
                          │  │   • Creates code weakness findings     │ │
                          │  │   • Maps findings to repositories      │ │
                          │  │   • Elevates to issues per policy      │ │
                          │  └────────────────────────────────────────┘ │
                          │                                             │
                          └─────────────────────────────────────────────┘
```

---

## Prerequisites

### Required Access

| Requirement | Description |
|-------------|-------------|
| **AWS Account** | Ability to provision EC2 instances and Security Groups |
| **Cortex Cloud Account** | Access to Application Security features |
| **Cortex Cloud Permissions** | Instance Admin or AppSec Admin role, OR RBAC View/Edit permissions for Data Sources |

### Software Requirements

| Software | Version | Purpose |
|----------|---------|---------|
| Terraform | >= 1.0.0 | Infrastructure provisioning |
| Python | >= 3.8 | Running the scanner |
| Git | Any recent | Cloning repositories |
| pip | Any recent | Installing Python dependencies |

### Python Dependencies

```
gitpython>=3.1.0
requests>=2.28.0
pytest>=7.0.0        # For testing only
pytest-mock>=3.10.0  # For testing only
```

---

## Project Structure

```
sast-sarif-log-generator/
├── infra/                          # Terraform configuration
│   ├── main.tf                     # EC2, Security Group, provisioners, outputs
│   ├── variables.tf                # Configurable variables
│   └── terraform.tfvars.example    # Example configuration file
├── samples/                        # Sample files
│   └── sample-validation.sarif     # Sample SARIF for Cortex Cloud validation
├── src/                            # Python application
│   ├── generate_sarif.py           # SARIF generator (clone → scan → output)
│   └── upload_findings.py          # Cortex Cloud uploader
├── tests/                          # Test suite
│   ├── __init__.py
│   ├── test_generate_sarif.py      # Unit tests for generator
│   ├── test_upload_findings.py     # Unit tests for uploader
│   └── test_integration.py         # End-to-end tests
├── .gitignore                      # Git ignore rules
├── run_scan.sh                     # Orchestration script
├── requirements.txt                # Python dependencies
├── pytest.ini                      # Pytest configuration
└── README.md                       # This file
```

---

## Deployment Guide

### 1. Local Development Setup

For local testing before deploying to AWS.

#### Windows

```bash
cd sast-sarif-log-generator

# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Verify installation
python src/generate_sarif.py --help
```

#### Linux / macOS / WSL

```bash
cd sast-sarif-log-generator

# Install Python if needed (Ubuntu/Debian)
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git

# Optional: Create 'python' alias (Ubuntu 24.04+)
sudo apt install -y python-is-python3

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Verify installation
python src/generate_sarif.py --help
```

> **Note:** On Ubuntu 24.04+, use `python3` instead of `python`, or install the `python-is-python3` package.

### 2. AWS Infrastructure Deployment

The Terraform configuration automatically:
- Provisions an EC2 instance with Ubuntu 22.04
- Configures security groups for SSH and outbound traffic
- Copies all application files to the instance
- Installs Python dependencies
- Configures environment variables (if Cortex credentials provided)

#### Step 1: Create an AWS Key Pair

An SSH key pair is **required** for Terraform to copy files to the instance.

```bash
# Option A: Create via AWS CLI
aws ec2 create-key-pair \
  --key-name sast-scanner-key \
  --query 'KeyMaterial' \
  --output text > ~/.ssh/sast-scanner-key.pem

chmod 400 ~/.ssh/sast-scanner-key.pem

# Option B: Create via AWS Console
# 1. Go to EC2 > Key Pairs > Create Key Pair
# 2. Download the .pem file
# 3. Move to ~/.ssh/ and chmod 400
```

#### Step 2: Configure Terraform Variables

Copy the example file and edit with your values:

```bash
cd infra
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:

```hcl
# Required: AWS Configuration
aws_region       = "us-east-1"
instance_type    = "t2.micro"
allowed_ssh_cidr = "203.0.113.50/32"  # Your IP address (use https://whatismyip.com)

# Required: SSH Key Configuration
key_name         = "sast-scanner-key"
private_key_path = "~/.ssh/sast-scanner-key.pem"

# Optional: Cortex Cloud Configuration (can configure later)
cortex_api_url        = "https://api.prismacloud.io/code/api/v1/..."
cortex_api_key_id     = "your-api-key-id"
cortex_api_key        = "your-api-key-secret"
cortex_repository_id  = "your-repository-asset-id"
cortex_branch         = "main"
```

#### Step 3: Initialize and Deploy

```bash
cd infra

# Initialize Terraform (downloads providers)
terraform init

# Preview what will be created
terraform plan

# Deploy infrastructure and application
terraform apply
```

> **Note:** Deployment includes file provisioning and may take 3-5 minutes.

#### Step 4: Review the Outputs

After successful deployment, Terraform displays:

```
Outputs:

app_directory      = "/opt/sast-scanner"
cortex_configured  = true
instance_id        = "i-0abc123def456"
instance_public_ip = "54.xxx.xxx.xxx"
scan_command       = "cd /opt/sast-scanner && ./run_scan.sh <repository-url>"
ssh_command        = "ssh -i ~/.ssh/sast-scanner-key.pem ubuntu@54.xxx.xxx.xxx"
```

### 3. Verify the Deployment

SSH into the instance and verify the installation:

```bash
# Use the ssh_command from Terraform output
ssh -i ~/.ssh/sast-scanner-key.pem ubuntu@54.xxx.xxx.xxx

# Verify application is installed
ls -la /opt/sast-scanner/

# Check Python environment
source /opt/sast-scanner/venv/bin/activate
python --version
pip list | grep -E "gitpython|requests"

# Verify Cortex configuration (if provided during deployment)
echo $CORTEX_API_URL
echo $CORTEX_REPOSITORY_ID

# Test the scanner
cd /opt/sast-scanner
./run_scan.sh https://github.com/psf/requests
```

### 4. Updating the Application

If you modify the source files, Terraform will automatically re-provision:

```bash
cd infra

# Terraform detects file changes via MD5 checksums
terraform apply
```

Files tracked for changes:
- `requirements.txt`
- `src/generate_sarif.py`
- `src/upload_findings.py`
- `run_scan.sh`

### 5. Manual Configuration (Alternative)

If you prefer to configure Cortex credentials manually after deployment:

```bash
# SSH into the instance
ssh -i ~/.ssh/sast-scanner-key.pem ubuntu@<instance_ip>

# Edit .bashrc
nano ~/.bashrc

# Add these lines at the end:
export CORTEX_API_URL="your-api-url"
export CORTEX_API_KEY_ID="your-key-id"
export CORTEX_API_KEY="your-key-secret"
export CORTEX_REPOSITORY_ID="your-repo-id"
export CORTEX_BRANCH="main"

# Reload configuration
source ~/.bashrc
```

### 6. Destroying the Infrastructure

To tear down all AWS resources:

```bash
cd infra
terraform destroy
```

> **Warning:** This will permanently delete the EC2 instance and all data on it.

---

## Cortex Cloud Integration

### 1. Onboard Repository to Cortex Cloud

Before uploading SARIF findings, the target repository must be onboarded to Cortex Cloud:

1. Navigate to **Inventory** → **All Assets** → **Repositories** (under Code)
2. Ensure the repository you want to scan is visible
3. Click on the repository and copy the **Asset ID** from the Properties panel

> **Important:** The repository must exist in Cortex Cloud before SARIF findings can be uploaded for it.

### 2. Configure the 3rd Party AppSec Collector

#### Step 1: Create the Collector

1. Log in to Cortex Cloud
2. Navigate to **Settings** → **Data Sources** (under Data Collection)
3. Click **+ Data Source**
4. Search for **3rd Party AppSec Collector**
5. Click to begin the integration wizard

#### Step 2: Configure Collector Name

1. Enter a **Collector Name** (e.g., "SAST Scanner" or use the tool name from SARIF: "DummySASTScanner")
2. Click **Generate API Key**

#### Step 3: Save API Credentials

You will receive:

| Credential | Description | HTTP Header | Environment Variable |
|------------|-------------|-------------|---------------------|
| **API Key ID** | Token identifier | `x-crtx-auth-id` | `CORTEX_API_KEY_ID` |
| **API Key Secret** | Secret token | `Authorization` | `CORTEX_API_KEY` |
| **API URL** | Endpoint for uploading SARIF data | - | `CORTEX_API_URL` |

> **Warning:** The API Key ID and Secret cannot be retrieved after closing the wizard. Save them securely.

#### Step 4: Test the Integration with Sample SARIF

Before completing the wizard, validate the SARIF format using the provided sample file:

1. On the **Test** step of the wizard, click **Browse**
2. Upload the sample file: `samples/sample-validation.sarif`
3. Verify you see: **"Validation completed successfully"**
4. Click **Done**

The sample file contains:
- 3 security rules (SQL Injection, Hardcoded Credential, Weak Cryptography)
- 3 sample findings with all mandatory Cortex Cloud fields
- Valid SARIF 2.1.0 structure

> **Note:** This validation only tests the file format. No findings will be created from the test upload.

### 3. Configure Environment Variables

Set the following environment variables on your EC2 instance (or local machine):

```bash
# Required: Cortex Cloud API Configuration
export CORTEX_API_URL="https://api.prismacloud.io/code/api/v1/scans/integrations"
export CORTEX_API_KEY_ID="your-api-key-id"
export CORTEX_API_KEY="your-api-key-secret"
export CORTEX_REPOSITORY_ID="your-repository-asset-id"

# Optional: Branch name (defaults to repository default branch)
export CORTEX_BRANCH="main"

# Optional: Target repository URL
export TARGET_REPO_URL="https://github.com/example/repo"
```

#### Persistent Configuration

For persistent configuration on EC2, add to `/etc/environment` or `~/.bashrc`:

```bash
# Add to ~/.bashrc
echo 'export CORTEX_API_URL="your-url"' >> ~/.bashrc
echo 'export CORTEX_API_KEY_ID="your-key-id"' >> ~/.bashrc
echo 'export CORTEX_API_KEY="your-key-secret"' >> ~/.bashrc
echo 'export CORTEX_REPOSITORY_ID="your-repo-id"' >> ~/.bashrc

# Reload
source ~/.bashrc
```

---

## Usage

### Running the Scanner

#### Option 1: Using the Orchestration Script (Recommended)

```bash
# Interactive mode (prompts for repository URL)
./run_scan.sh

# With repository URL as argument
./run_scan.sh https://github.com/psf/requests

# Using environment variable
export TARGET_REPO_URL="https://github.com/psf/requests"
./run_scan.sh
```

The orchestration script will:
1. Check all dependencies
2. Prompt for repository URL if not provided
3. Generate SARIF findings
4. Upload to Cortex Cloud (if credentials are configured)

#### Option 2: Running Components Separately

```bash
# Step 1: Generate SARIF file
python src/generate_sarif.py https://github.com/psf/requests -o findings.sarif

# Step 2: Upload to Cortex Cloud
python src/upload_findings.py -f findings.sarif
```

### Command-Line Options

#### Generator (`generate_sarif.py`)

```
usage: generate_sarif.py [-h] [-o OUTPUT] [-n NUM_FINDINGS] repo_url

positional arguments:
  repo_url              Git repository URL to clone and scan

optional arguments:
  -h, --help            Show help message
  -o, --output OUTPUT   Output file path (default: findings.sarif)
  -n, --num-findings N  Number of findings to generate (default: random 5-30)
```

**Examples:**

```bash
# Basic usage
python src/generate_sarif.py https://github.com/psf/requests

# Custom output file
python src/generate_sarif.py https://github.com/psf/requests -o my_scan.sarif

# Specific number of findings
python src/generate_sarif.py https://github.com/psf/requests -n 15
```

#### Uploader (`upload_findings.py`)

```
usage: upload_findings.py [-h] [-f FILE] [--api-url URL] [--api-key-id ID]
                          [--api-key KEY] [--repository-id ID] [--branch NAME]
                          [--dry-run]

optional arguments:
  -h, --help            Show help message
  -f, --file FILE       Path to SARIF file (default: findings.sarif)
  --api-url URL         Cortex API URL (or use CORTEX_API_URL env var)
  --api-key-id ID       API Key ID (or use CORTEX_API_KEY_ID env var)
  --api-key KEY         API Key Secret (or use CORTEX_API_KEY env var)
  --repository-id ID    Repository Asset ID (or use CORTEX_REPOSITORY_ID env var)
  --branch NAME         Branch name (or use CORTEX_BRANCH env var)
  --dry-run             Validate without uploading
```

**Examples:**

```bash
# Using environment variables (recommended)
python src/upload_findings.py -f findings.sarif

# Using command-line arguments
python src/upload_findings.py \
  --api-url "https://api.prismacloud.io/..." \
  --api-key-id "key-id" \
  --api-key "key-secret" \
  --repository-id "repo-123" \
  --branch "main" \
  -f findings.sarif

# Dry run (validate only)
python src/upload_findings.py --dry-run -f findings.sarif
```

---

## SARIF Output Format

The generated SARIF file conforms to [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) and includes all fields required by Cortex Cloud:

### Mandatory Fields

| Field Path | Description |
|------------|-------------|
| `version` | Must be "2.1.0" |
| `tool.driver.name` | Tool identifier ("DummySASTScanner") |
| `tool.driver.rules` | Array of rule definitions |
| `results[].ruleId` | Must match a defined rule ID |
| `results[].message.text` | Human-readable finding description |
| `results[].locations[].physicalLocation.artifactLocation.uri` | File path |
| `results[].locations[].physicalLocation.region.startLine` | Line number |

### Optional Fields

| Field Path | Description |
|------------|-------------|
| `results[].level` | Severity: error, warning, note, or none |

### Sample Output Structure

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "DummySASTScanner",
          "version": "1.0.0",
          "rules": [
            {
              "id": "SAST001",
              "name": "sql-injection",
              "shortDescription": { "text": "SQL Injection Vulnerability" },
              "helpUri": "https://owasp.org/..."
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "SAST001",
          "level": "error",
          "message": { "text": "SQL query constructed using string concatenation" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/database.py" },
                "region": { "startLine": 42 }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

---

## Security Rules

The generator includes 8 predefined security rules based on OWASP guidelines:

| Rule ID | Name | Severity | Description |
|---------|------|----------|-------------|
| SAST001 | SQL Injection | Error | User input in SQL queries without parameterization |
| SAST002 | Hardcoded Credential | Error | Sensitive credentials embedded in source code |
| SAST003 | Command Injection | Error | User input passed to shell commands |
| SAST004 | Path Traversal | Warning | User input in file path operations |
| SAST005 | Insecure Deserialization | Error | Untrusted data deserialization |
| SAST006 | Weak Cryptography | Warning | Use of deprecated cryptographic algorithms |
| SAST007 | Cross-Site Scripting (XSS) | Error | User input rendered without encoding |
| SAST008 | Insecure Random | Warning | Predictable random number generation |

---

## Testing

### Run All Tests

```bash
# Install test dependencies
pip install -r requirements.txt

# Run all tests
pytest

# Run with verbose output
pytest -v

# Run with coverage
pytest --cov=src
```

### Run Specific Test Suites

```bash
# Unit tests only (fast, no network required)
pytest tests/test_generate_sarif.py tests/test_upload_findings.py

# Integration tests only (requires network)
pytest tests/test_integration.py

# Run tests matching a pattern
pytest -k "test_sarif"
```

### Test Categories

| Test File | Coverage | Network Required |
|-----------|----------|------------------|
| `test_generate_sarif.py` | Rules, file discovery, SARIF structure | No |
| `test_upload_findings.py` | Config, validation, HTTP responses | No (mocked) |
| `test_integration.py` | End-to-end with real repositories | Yes |

---

## Troubleshooting

### Common Issues

#### 1. "Missing required configuration" Error

**Cause:** One or more required environment variables are not set.

**Solution:**
```bash
# Verify all variables are set
echo $CORTEX_API_URL
echo $CORTEX_API_KEY_ID
echo $CORTEX_API_KEY
echo $CORTEX_REPOSITORY_ID

# Set missing variables
export CORTEX_API_URL="your-url"
```

#### 2. "401 Unauthorized" Error

**Cause:** Invalid or expired API credentials.

**Solution:**
- Verify API Key ID and API Key Secret are correct
- Check if the API key has expired in Cortex Cloud
- Regenerate API credentials if needed

#### 3. "404 Not Found" Error

**Cause:** Repository ID doesn't exist in Cortex Cloud.

**Solution:**
- Verify the repository is onboarded to Cortex Cloud
- Check the Repository Asset ID is correct
- Navigate to Inventory → Repositories to find the correct ID

#### 4. "SARIF file exceeds 10 MB limit" Error

**Cause:** Generated SARIF file is too large.

**Solution:**
- Reduce the number of findings using `-n` flag
- Target a smaller repository

#### 5. "Error cloning repository"

**Cause:** Cannot access the Git repository.

**Solution:**
- Verify the repository URL is correct
- Check if the repository is public or if credentials are needed
- Verify network connectivity (especially on EC2)

### Debug Mode

For detailed logging, run Python scripts with increased verbosity:

```bash
# Add print statements or use Python's logging
python -u src/generate_sarif.py https://github.com/psf/requests 2>&1 | tee scan.log
```

### Validating SARIF Output

Use the dry-run mode to validate without uploading:

```bash
python src/upload_findings.py --dry-run -f findings.sarif
```

This will validate:
- File exists and is under 10 MB
- Valid JSON structure
- SARIF version is 2.1.0
- All mandatory fields are present
- All ruleIds reference defined rules

---

## Reference Resources

### Cortex Cloud Documentation

- [Onboard the 3rd Party AppSec Collector](https://docs-cortex.paloaltonetworks.com/r/Cortex-Cloud-Posture-Management/Cortex-Cloud-Application-Security/Onboard-the-3rd-Party-AppSec-Collector)

### SARIF Specification

- [SARIF 2.1.0 Specification (OASIS)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [Microsoft SARIF Tutorials](https://github.com/microsoft/sarif-tutorials)
- [SARIF Schema](https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json)

### Security References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE (Common Weakness Enumeration)](https://cwe.mitre.org/)

---

## License

This project is provided for educational and testing purposes.

---

## Support

For issues and feature requests, please open an issue in the project repository.
