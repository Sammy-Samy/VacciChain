#!/bin/bash

# Script to test security headers on VacciChain frontend and backend
# Usage: ./scripts/test-security-headers.sh [URL] [BACKEND_URL]
# Default URL: http://localhost:3000
#
# Environment presets (external / deployed environments):
#   ENV=staging    ./scripts/test-security-headers.sh
#   ENV=production ./scripts/test-security-headers.sh
#   STAGING_FRONTEND_URL / STAGING_BACKEND_URL and
#   PRODUCTION_FRONTEND_URL / PRODUCTION_BACKEND_URL override the presets.
#
# Response classes covered: HTML, API, error, redirect, and health responses.
# The script fails on missing headers, unexpected values, and conflicting
# duplicate headers (e.g. a proxy and the application both emitting a header).

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

ENV="${ENV:-local}"

case "$ENV" in
    local)
        DEFAULT_FRONTEND_URL="http://localhost:3000"
        DEFAULT_BACKEND_URL="http://localhost:4000"
        ;;
    staging)
        DEFAULT_FRONTEND_URL="${STAGING_FRONTEND_URL:-https://staging.vaccichain.example.com}"
        DEFAULT_BACKEND_URL="${STAGING_BACKEND_URL:-https://staging-api.vaccichain.example.com}"
        ;;
    production)
        DEFAULT_FRONTEND_URL="${PRODUCTION_FRONTEND_URL:-https://vaccichain.example.com}"
        DEFAULT_BACKEND_URL="${PRODUCTION_BACKEND_URL:-https://api.vaccichain.example.com}"
        ;;
    *)
        echo -e "${RED}Unknown ENV '$ENV'. Expected one of: local, staging, production${NC}"
        exit 2
        ;;
esac

FRONTEND_URL="${1:-$DEFAULT_FRONTEND_URL}"
BACKEND_URL="${2:-$DEFAULT_BACKEND_URL}"

# Headers that must be emitted exactly once per response. Duplicates indicate
# a proxy/application conflict that needs to be reconciled.
SINGLE_VALUE_HEADERS=(
    "Content-Security-Policy"
    "X-Frame-Options"
    "X-Content-Type-Options"
    "Referrer-Policy"
    "X-XSS-Protection"
    "Permissions-Policy"
    "Strict-Transport-Security"
)

echo -e "${BLUE}🔒 VacciChain Security Headers Test${NC}"
echo -e "${BLUE}====================================${NC}"
echo -e "Environment: ${YELLOW}${ENV}${NC}"
echo -e "Frontend:    ${FRONTEND_URL}"
echo -e "Backend:     ${BACKEND_URL}\n"

# Fetch the response headers for a URL, following no redirects so that
# redirect responses can be inspected directly.
fetch_headers() {
    local url=$1
    curl -s -I --max-time 15 "$url" 2>/dev/null || true
}

# Function to check if a header exists and display it
check_header() {
    local url=$1
    local header_name=$2
    local expected=$3

    local headers
    headers=$(fetch_headers "$url")

    local matches
    matches=$(echo "$headers" | grep -i "^${header_name}:" || echo "")

    if [ -n "$matches" ]; then
        local count
        count=$(echo "$matches" | grep -c . || true)
        echo -e "${GREEN}✓${NC} ${header_name}: $(echo "$matches" | head -n1 | sed 's/^[^:]*: *//')"
        if [ "$count" -gt 1 ]; then
            echo -e "  ${RED}✗ Conflicting duplicate ${header_name} headers (${count} values)${NC}"
            echo "$matches" | sed 's/^/    /'
            return 1
        fi
        if [ -n "$expected" ]; then
            if echo "$matches" | grep -qi "$expected"; then
                echo -e "  ${GREEN}→ Contains expected value: $expected${NC}"
            else
                echo -e "  ${RED}✗ Expected to contain: $expected${NC}"
                return 1
            fi
        fi
    else
        echo -e "${RED}✗${NC} ${header_name}: ${RED}NOT FOUND${NC}"
        return 1
    fi
}

# Check that no single-value security header is emitted more than once.
check_no_duplicate_headers() {
    local url=$1
    local headers
    headers=$(fetch_headers "$url")
    local ok=true

    for header in "${SINGLE_VALUE_HEADERS[@]}"; do
        local count
        count=$(echo "$headers" | grep -ci "^${header}:" || true)
        if [ "$count" -gt 1 ]; then
            echo -e "  ${RED}✗ Duplicate ${header} header (${count} values) - proxy/application conflict${NC}"
            ok=false
        fi
    done

    if [ "$ok" = true ]; then
        echo -e "  ${GREEN}✓ No duplicate security headers${NC}"
    fi
    [ "$ok" = true ]
}

# Check the HTTP status code of a URL.
check_status() {
    local url=$1
    local expected_pattern=$2
    local status
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 "$url" 2>/dev/null || echo "000")

    if echo "$status" | grep -qE "$expected_pattern"; then
        echo -e "  ${GREEN}✓ Status ${status} matches ${expected_pattern}${NC}"
        return 0
    else
        echo -e "  ${RED}✗ Status ${status} does not match ${expected_pattern}${NC}"
        return 1
    fi
}

# Check a response class: status code, required headers, and duplicates.
check_response_class() {
    local label=$1
    local url=$2
    local status_pattern=$3
    shift 3

    echo -e "${BLUE}${label}: ${url}${NC}"
    echo "----------------------------------------"

    local pass=true
    check_status "$url" "$status_pattern" || pass=false

    for spec in "$@"; do
        local name="${spec%%=*}"
        local expected="${spec#*=}"
        check_header "$url" "$name" "$expected" || pass=false
    done

    check_no_duplicate_headers "$url" || pass=false
    echo ""
    [ "$pass" = true ]
}

# Response class 1: HTML (frontend document)
FRONTEND_PASS=true
check_response_class "HTML response (frontend)" "$FRONTEND_URL" "^2[0-9][0-9]$" \
    "Content-Security-Policy=default-src" \
    "X-Frame-Options=DENY" \
    "X-Content-Type-Options=nosniff" \
    "Referrer-Policy=strict-origin-when-cross-origin" \
    "X-XSS-Protection=1; mode=block" \
    "Permissions-Policy=" || FRONTEND_PASS=false

# Response class 2: API (backend JSON endpoint)
API_PASS=true
check_response_class "API response (backend)" "${BACKEND_URL}/api/health" "^2[0-9][0-9]$" \
    "X-Frame-Options=DENY" \
    "X-Content-Type-Options=nosniff" \
    "Referrer-Policy=strict-origin-when-cross-origin" \
    "X-XSS-Protection=1; mode=block" \
    "Content-Security-Policy=" || API_PASS=false

# Response class 3: Health (backend health endpoint)
HEALTH_PASS=true
check_response_class "Health response (backend)" "${BACKEND_URL}/health" "^2[0-9][0-9]$" \
    "X-Frame-Options=DENY" \
    "X-Content-Type-Options=nosniff" \
    "Referrer-Policy=strict-origin-when-cross-origin" \
    "X-XSS-Protection=1; mode=block" \
    "Content-Security-Policy=" || HEALTH_PASS=false

# Response class 4: Error (unknown route should still carry headers)
ERROR_PASS=true
check_response_class "Error response (frontend 404)" "${FRONTEND_URL}/__nonexistent-route-for-header-test__" "^4[0-9][0-9]$" \
    "X-Frame-Options=DENY" \
    "X-Content-Type-Options=nosniff" \
    "Referrer-Policy=strict-origin-when-cross-origin" || ERROR_PASS=false

# Response class 5: Redirect (HTTP -> HTTPS or canonical redirect)
REDIRECT_PASS=true
check_response_class "Redirect response (frontend)" "${FRONTEND_URL}/" "^3[0-9][0-9]$" \
    "X-Content-Type-Options=nosniff" || REDIRECT_PASS=false

echo ""
echo -e "${BLUE}====================================${NC}"

# Summary
if [ "$FRONTEND_PASS" = true ] && [ "$API_PASS" = true ] && [ "$HEALTH_PASS" = true ] && [ "$ERROR_PASS" = true ] && [ "$REDIRECT_PASS" = true ]; then
    echo -e "${GREEN}✓ All security headers are properly configured for ${ENV}!${NC}"
    echo ""
    echo -e "${BLUE}Next steps:${NC}"
    echo "1. Test with securityheaders.com for comprehensive analysis"
    echo "2. Test with Mozilla Observatory: https://observatory.mozilla.org/"
    echo "3. Verify CSP doesn't break functionality in browser console"
    exit 0
else
    echo -e "${RED}✗ Some security headers are missing, misconfigured, or conflicting in ${ENV}${NC}"
    echo ""
    echo -e "${YELLOW}Troubleshooting:${NC}"
    echo "1. Ensure Docker containers are running: docker compose up"
    echo "2. Check Nginx configuration: frontend/nginx.conf"
    echo "3. Check backend middleware: backend/src/middleware/securityHeaders.js"
    echo "4. Reconcile duplicate headers between the proxy and the application"
    echo "5. Restart services after configuration changes"
    exit 1
fi
