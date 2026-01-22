#!/bin/bash
#
# SAST Scanner Orchestration Script
#
# This script orchestrates the SARIF generation and upload process:
# 1. Prompts for repository URL if not set
# 2. Generates SARIF findings
# 3. Optionally uploads to Cortex Cloud if credentials are configured
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Script directory (for locating Python scripts)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_FILE="${SCRIPT_DIR}/findings.sarif"

# Print colored message
print_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Print banner
print_banner() {
    echo ""
    echo "========================================"
    echo "    SAST SARIF Findings Generator"
    echo "========================================"
    echo ""
}

# Check for required dependencies
check_dependencies() {
    print_info "Checking dependencies..."

    if ! command -v python3 &> /dev/null; then
        print_error "Python 3 is not installed"
        exit 1
    fi

    if ! command -v git &> /dev/null; then
        print_error "Git is not installed"
        exit 1
    fi

    # Check Python packages
    if ! python3 -c "import git" &> /dev/null; then
        print_error "Python package 'gitpython' is not installed"
        print_info "Run: pip install gitpython"
        exit 1
    fi

    if ! python3 -c "import requests" &> /dev/null; then
        print_error "Python package 'requests' is not installed"
        print_info "Run: pip install requests"
        exit 1
    fi

    print_success "All dependencies satisfied"
}

# Get repository URL
get_repo_url() {
    # Check if TARGET_REPO_URL is set
    if [[ -n "${TARGET_REPO_URL}" ]]; then
        print_info "Using repository from TARGET_REPO_URL: ${TARGET_REPO_URL}"
        REPO_URL="${TARGET_REPO_URL}"
        return
    fi

    # Check if passed as argument
    if [[ -n "$1" ]]; then
        print_info "Using repository from argument: $1"
        REPO_URL="$1"
        return
    fi

    # Prompt user for input
    echo ""
    read -p "Enter Git repository URL to scan: " REPO_URL

    if [[ -z "${REPO_URL}" ]]; then
        print_error "No repository URL provided"
        exit 1
    fi
}

# Generate SARIF findings
generate_findings() {
    print_info "Generating SARIF findings for: ${REPO_URL}"
    echo ""

    if python3 "${SCRIPT_DIR}/src/generate_sarif.py" "${REPO_URL}" -o "${OUTPUT_FILE}"; then
        echo ""
        print_success "SARIF report generated: ${OUTPUT_FILE}"
        return 0
    else
        echo ""
        print_error "Failed to generate SARIF report"
        return 1
    fi
}

# Check if Cortex credentials are configured
check_cortex_credentials() {
    if [[ -n "${CORTEX_API_URL}" && -n "${CORTEX_API_KEY_ID}" && -n "${CORTEX_API_KEY}" && -n "${CORTEX_REPOSITORY_ID}" ]]; then
        return 0
    fi
    return 1
}

# Upload findings to Cortex
upload_findings() {
    print_info "Uploading findings to Cortex Cloud..."
    echo ""

    if python3 "${SCRIPT_DIR}/src/upload_findings.py" -f "${OUTPUT_FILE}"; then
        echo ""
        print_success "Findings uploaded successfully"
        return 0
    else
        echo ""
        print_error "Failed to upload findings"
        return 1
    fi
}

# Main execution
main() {
    print_banner

    # Check dependencies
    check_dependencies
    echo ""

    # Get repository URL
    get_repo_url "$1"
    echo ""

    # Generate findings
    if ! generate_findings; then
        exit 1
    fi
    echo ""

    # Check for Cortex credentials and upload
    if check_cortex_credentials; then
        print_info "Cortex Cloud credentials detected"
        upload_findings
    else
        print_warning "Cortex Cloud credentials not configured"
        print_info "Set the following environment variables to enable upload:"
        print_info "  - CORTEX_API_URL        : API endpoint URL from Cortex Cloud"
        print_info "  - CORTEX_API_KEY_ID     : API Key ID (token_id)"
        print_info "  - CORTEX_API_KEY        : API Key Secret (api_token)"
        print_info "  - CORTEX_REPOSITORY_ID  : Repository Asset ID from Cortex Cloud"
        print_info "  - CORTEX_BRANCH         : (Optional) Branch name"
        print_info "SARIF file available locally: ${OUTPUT_FILE}"
    fi

    echo ""
    echo "========================================"
    print_success "Scan complete!"
    echo "========================================"
}

# Run main function with all arguments
main "$@"
