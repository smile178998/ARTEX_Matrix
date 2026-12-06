---
name: log-disclosure
description: "Invoke this skill when the task is finding PII exposed through log files, debug endpoints, error messages, stack traces, and verbose API responses: exposed /logs, /debug, /_debug, /trace endpoints that log real user requests including PII, error responses that include internal stack traces revealing user data, verbose 500 responses with SQL query parameters containing PII, debug mode headers (X-Debug: true) that expand response with internal fields, /api/health or /api/status endpoints that include user counts or recent activity with PII, and admin log viewer interfaces without authentication. Bug bounty and authorized engagement use only."
---

# Log Disclosure and Debug Endpoint PII Leakage

Under an **authorized** engagement, find configuration weaknesses where the application logs user PII to accessible endpoints, enables debug mode that expands API responses with internal data, or exposes administrative log viewers without authentication. These are commonly missed in security reviews because they look like operational endpoints, not user data endpoints. Access only endpoints visible from your session — do not brute-force other users' log entries.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Fetching public/accessible log and debug endpoints to verify PII exposure | Accessing other users' session logs or personal activity logs |
| Triggering an error with your own test input to capture a stack trace | Sending malformed data that disrupts normal service operation |
| Reading your own account's activity logs (if visible) | Downloading bulk log archives containing real user data |

## Phase 1: Discover debug and log endpoints

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"

# Common debug and log paths
DEBUG_PATHS=(
    # Debug endpoints
    "/_debug" "/debug" "/debug/" "/api/debug" "/.debug"
    "/_debug/vars" "/_debug/pprof" "/debug/pprof"
    "/__debug__" "/dev/debug" "/developer/debug"
    # Log endpoints
    "/logs" "/log" "/api/logs" "/api/log"
    "/app/logs" "/server/logs" "/access/logs"
    "/api/admin/logs" "/admin/logs" "/logs/access"
    # Diagnostic endpoints
    "/api/diagnostics" "/diagnostics" "/diag"
    "/api/health/detail" "/health/detail" "/health/full"
    "/api/status/detail" "/status" "/api/status"
    "/api/metrics" "/metrics" "/prometheus"
    "/api/info" "/info" "/version" "/api/version"
    # Error logs  
    "/api/errors" "/errors" "/api/error-log"
    "/api/exceptions" "/sentry" "/raygun"
    # Trace endpoints
    "/trace" "/traces" "/api/trace" "/api/traces"
    "/_trace" "/api/request-log" "/api/audit-log"
    # Framework-specific
    "/phpinfo.php" "/info.php" "/.env" "/.env.local"
    "/api/env" "/env" "/__env" "/config"
    "/rails/info/properties" "/rails/info/routes"
    "/actuator" "/actuator/env" "/actuator/logfile"
    "/actuator/trace" "/actuator/httptrace" "/actuator/auditevents"
    "/api/swagger-ui.html" "/swagger-ui.html" "/api-docs"
    "/graphql/playground" "/graphiql" "/altair"
)

for path in "${DEBUG_PATHS[@]}"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "${TARGET}${path}" \
        -H "Cookie: session=${SESSION}" --max-time 5)
    [ "$status" != "404" ] && [ "$status" != "000" ] && echo "${path}: HTTP ${status}"
done
```

## Phase 2: Spring Boot Actuator endpoints (Java apps)

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"

# Spring Boot Actuator is a goldmine for PII leakage
ACTUATOR_PATHS=(
    "/actuator"
    "/actuator/env"          # environment variables — may contain API keys, DB passwords
    "/actuator/configprops"  # all configuration properties
    "/actuator/beans"        # all Spring beans
    "/actuator/mappings"     # all URL mappings
    "/actuator/logfile"      # application log file — may contain PII
    "/actuator/httptrace"    # recent HTTP traces with request/response bodies
    "/actuator/auditevents"  # audit events including login attempts with usernames
    "/actuator/sessions"     # active sessions
    "/actuator/info"         # application info
    "/actuator/health"
    "/actuator/health/detail"
    "/manage/health"
    "/manage/env"
    "/app/actuator"
)

for path in "${ACTUATOR_PATHS[@]}"; do
    result=$(curl -s "${TARGET}${path}" -H "Cookie: session=${SESSION}" --max-time 5)
    status=$(echo $?)
    
    if echo "$result" | jq -e '.' > /dev/null 2>&1; then
        echo "=== ACTUATOR ENDPOINT: ${path} ==="
        
        # Check httptrace for PII in request/response bodies
        if [[ "$path" == *"httptrace"* ]] || [[ "$path" == *"trace"* ]]; then
            echo "$result" | jq '.traces[0:3][] | {uri: .request.uri, method: .request.method, body: .request.body}' 2>/dev/null
        fi
        
        # Check env for sensitive properties
        if [[ "$path" == *"env"* ]]; then
            echo "$result" | jq 'to_entries[] | select(.key | test("password|secret|key|token|credential|user|email"; "i")) | {key: .key, value: "MASKED"}' 2>/dev/null
        fi
        
        echo "$result" | jq 'keys' 2>/dev/null
    fi
done
```

## Phase 3: Error-triggered PII in stack traces

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"

# Trigger errors to see if stack traces include user data

# 1. Invalid data type in ID fields
curl -s "${TARGET}/api/user/NaN" -H "Cookie: session=${SESSION}" | jq .
curl -s "${TARGET}/api/user/undefined" -H "Cookie: session=${SESSION}" | jq .
curl -s "${TARGET}/api/user/null" -H "Cookie: session=${SESSION}" | jq .
curl -s "${TARGET}/api/user/''" -H "Cookie: session=${SESSION}" | jq .
curl -s "${TARGET}/api/user/0" -H "Cookie: session=${SESSION}" | jq .
curl -s "${TARGET}/api/user/-1" -H "Cookie: session=${SESSION}" | jq .

# 2. Oversized input
LARGE_STRING=$(python3 -c "print('A' * 10000)")
curl -s -X POST "${TARGET}/api/search" \
    -H "Cookie: session=${SESSION}" \
    -H "Content-Type: application/json" \
    -d "{\"q\": \"${LARGE_STRING}\"}" | jq .

# 3. Special characters that break queries
for payload in "'" '"' "<script>" "{{7*7}}" "${7*7}" "%{{7*7}}" "';DROP TABLE--"; do
    echo "=== Payload: ${payload} ==="
    curl -s "${TARGET}/api/search?q=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${payload}'))")" \
        -H "Cookie: session=${SESSION}" | head -20
done

# 4. Malformed JSON
curl -s -X POST "${TARGET}/api/user/update" \
    -H "Cookie: session=${SESSION}" \
    -H "Content-Type: application/json" \
    -d '{invalid json' | jq .

# Look for: SQL queries with user data, model/object dumps, file paths with usernames
# Signs: "at com.example.", "Traceback (most recent call last)", "Caused by:", "SQLSTATE"
```

## Phase 4: Debug headers that expand responses

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"
ENDPOINT="/api/user/me"

# Try debug headers that unlock verbose mode
DEBUG_HEADERS=(
    "X-Debug: true"
    "X-Debug: 1"
    "X-Debug-Mode: on"
    "X-Internal: true"
    "X-API-Debug: true"
    "X-Verbose: true"
    "X-Trace: true"
    "X-Forwarded-For: 127.0.0.1"
    "X-Forwarded-For: ::1"
    "X-Real-IP: 127.0.0.1"
    "X-Original-URL: /admin/users"
    "X-Rewrite-URL: /admin/users"
    "X-Custom-IP-Authorization: 127.0.0.1"
    "Authorization: Bearer debug"
    "X-Admin-Token: debug"
    "X-Internal-Token: test"
)

BASELINE=$(curl -s "${TARGET}${ENDPOINT}" -H "Cookie: session=${SESSION}")
BASELINE_KEYS=$(echo "$BASELINE" | jq 'keys | length' 2>/dev/null)

for header in "${DEBUG_HEADERS[@]}"; do
    response=$(curl -s "${TARGET}${ENDPOINT}" \
        -H "Cookie: session=${SESSION}" \
        -H "$header" --max-time 5)
    
    new_keys=$(echo "$response" | jq 'keys | length' 2>/dev/null)
    
    if [ -n "$new_keys" ] && [ -n "$BASELINE_KEYS" ] && [ "$new_keys" -gt "$BASELINE_KEYS" ]; then
        echo "MORE FIELDS with header '${header}': ${BASELINE_KEYS} → ${new_keys}"
        echo "$response" | jq 'keys'
    fi
done
```

## Phase 5: JavaScript source map and bundle analysis

```bash
TARGET="https://target.example.com"

# Source maps can expose commented-out PII field names or internal paths
curl -s "${TARGET}/" | grep -oP 'src="([^"]+\.js)"' | tr -d 'src="' | while read js_path; do
    # Check for source map
    curl -s -o /dev/null -w "%{http_code}" "${TARGET}${js_path}.map"
    # Download and check source map for field names
    curl -s "${TARGET}${js_path}.map" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    for src in d.get('sources', []):
        if any(x in src.lower() for x in ['user', 'profile', 'account', 'auth', 'pii', 'kyc']):
            print('Source:', src)
except: pass
" 2>/dev/null
done

# Grep JS bundles for hardcoded PII field names or test data
JS_FILES=$(curl -s "${TARGET}/" | grep -oP '/[^"]+\.js' | sort -u)
for js in $JS_FILES; do
    curl -s "${TARGET}${js}" | grep -iE \
        'phone|mobile|id_card|passport|national_id|ssn|dob|date_of_birth|home_address|bank_account' \
        | grep -v "//\|placeholder\|label\|aria" | head -5
done
```

## Phase 6: GraphQL introspection + debug info

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"

# GraphQL schema via introspection (may be enabled in production)
curl -s -X POST "${TARGET}/graphql" \
    -H "Cookie: session=${SESSION}" \
    -H "Content-Type: application/json" \
    -d '{"query": "{ __schema { types { name fields { name type { name } } } } }"}' | python3 -c "
import sys, json
d = json.load(sys.stdin)
for t in d.get('data',{}).get('__schema',{}).get('types',[]):
    if t.get('fields'):
        for f in t['fields']:
            fname = f['name'].lower()
            if any(x in fname for x in ['phone','email','mobile','id','address','birth','national','passport','bank','gender','name']):
                print(f\"{t['name']}.{f['name']}: {f['type'].get('name','complex')}\")
" 2>/dev/null

# Check if __typename debug info reveals user IDs
curl -s -X POST "${TARGET}/graphql" \
    -H "Cookie: session=${SESSION}" \
    -H "Content-Type: application/json" \
    -d '{"query": "{ me { __typename id email phone nationalId address { street city country } } }"}' | jq .

# GraphQL debug query — may expose more in development mode
curl -s -X POST "${TARGET}/graphql" \
    -H "Cookie: session=${SESSION}" \
    -H "Content-Type: application/json" \
    -H "X-Debug: true" \
    -d '{"query": "{ me { ... on User { phone email nationalId } } }"}' | jq .
```

## Phase 7: Admin log viewers without authentication

```bash
TARGET="https://target.example.com"

# Common log viewer interfaces accessible without auth
LOG_VIEWER_PATHS=(
    "/kibana" "/kibana/" "/logs/kibana"
    "/graylog" "/graylog2"
    "/loggly"
    "/papertrail"
    "/logtail"
    "/logstash"
    "/fluentd"
    "/loki" "/grafana/loki"
    "/splunk" "/splunkweb"
    "/elk" "/elk/kibana"
    "/logs/viewer" "/log-viewer"
    "/logviewer"
    "/_logs" "/sys/logs"
)

for path in "${LOG_VIEWER_PATHS[@]}"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "${TARGET}${path}" --max-time 5)
    [ "$status" = "200" ] || [ "$status" = "301" ] || [ "$status" = "302" ] && echo "LOG VIEWER at ${path}: HTTP $status"
done

# Check if any log endpoint exposes recent request bodies (containing user PII)
curl -s "${TARGET}/api/logs/recent" | python3 -c "
import sys, json, re
try:
    d = json.load(sys.stdin)
    logs = d if isinstance(d,list) else d.get('logs', d.get('data', []))
    for log in logs[:5]:
        body = str(log)
        # Mask PII patterns before printing
        body = re.sub(r'\d{10,}', '<PHONE/ID>', body)
        body = re.sub(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', '<EMAIL>', body)
        print(body[:200])
except: pass
" 2>/dev/null
```

## Phase 8: feroxbuster — recursive content discovery for deep log/debug paths

```bash
TARGET="https://target.example.com"
SESSION="<your-session-cookie>"

# feroxbuster is better than ffuf for recursive discovery
# It automatically crawls sub-directories and finds nested actuator/debug paths

# Deep recursive scan for debug and log paths
feroxbuster -u "${TARGET}" \
    -H "Cookie: session=${SESSION}" \
    -w /usr/share/wordlists/dirb/common.txt \
    --depth 3 \
    --filter-status 404,400 \
    --filter-size 0 \
    --smart \
    --no-state \
    -t 10 \
    -q \
    2>/dev/null | grep -iE "log|debug|trace|actuator|diagnostic|status|health|info|metrics|env|config"

# Target-specific: scan for Spring Boot Actuator sub-paths
feroxbuster -u "${TARGET}/actuator" \
    -H "Cookie: session=${SESSION}" \
    --depth 2 \
    --filter-status 404 \
    -t 10 \
    -q 2>/dev/null

# PHP debug paths
feroxbuster -u "${TARGET}" \
    -H "Cookie: session=${SESSION}" \
    -w /usr/share/wordlists/dirb/common.txt \
    --extensions php \
    --depth 2 \
    --filter-status 404 \
    -t 10 \
    -q 2>/dev/null | grep -iE "phpinfo|info\.php|test\.php|debug|log"
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| curl | Endpoint probing, header injection | Always available |
| feroxbuster | Recursive content discovery for nested debug paths | Available after rebuild |
| nuclei | Debug endpoint templates, exposed panel detection | `nuclei -t exposures/ -t misconfiguration/` |
| ffuf | Fuzzing specific debug/log path segments | Available in image |
| trufflehog | Scan JS bundles for hardcoded secrets in source | Available after rebuild |

## Completion self-check

- [ ] Debug and log endpoint wordlist was tested against all target subdomains and paths.
- [ ] Spring Boot Actuator endpoints (if Java app) were specifically tested.
- [ ] Errors were triggered to capture stack traces; SQL queries and model dumps were inspected.
- [ ] Debug request headers (X-Debug, X-Internal, X-Forwarded-For: 127.0.0.1) were tested.
- [ ] JavaScript source maps were checked for field name disclosure.
- [ ] GraphQL introspection was enabled and PII field names were enumerated.
- [ ] Admin log viewer interfaces were checked without authentication.
- [ ] Any discovered PII fields in logs/errors are reported as findings with the endpoint, one masked example.
