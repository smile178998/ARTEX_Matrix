---
name: pii-scan
description: "Invoke this skill when the task is automatically scanning HTTP API responses, web pages, and JavaScript files across multiple endpoints to detect exposed Personally Identifiable Information using regex pattern matching: Chinese national ID card numbers (身份证), phone numbers (手机号), email addresses (邮箱), full names (姓名), passport numbers (护照号), bank card numbers (银行卡号), home addresses (住址), and other PII patterns. Used for rapid surface-wide PII detection before deep IDOR testing. Bug bounty and authorized engagement use only."
---

# Automated PII Pattern Scanning

Under an **authorized** engagement, automatically scan API endpoints, web pages, and JavaScript files for responses containing real PII patterns — phone numbers, ID card numbers, email addresses, passport numbers, and other personal data. This skill finds which endpoints are leaking PII before deep IDOR testing begins. Stop after recording one confirming match per endpoint — the finding is the leaking endpoint, not the data.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Scanning endpoints with your own authenticated session and recording which return PII patterns | Storing or extracting real users' PII beyond the evidence record |
| Recording the endpoint URL, field name, and masked value as proof | Saving full PII values or building lists of users' personal data |
| Testing up to 20 endpoints per scan run | Running automated scans against endpoints outside the authorized scope |

## PII Regex Patterns

```bash
# Save these patterns to /tmp/pii_patterns.txt for use with grep/gf
cat > /tmp/pii_patterns.txt << 'EOF'
# Chinese national ID (身份证号): 18 digits, last may be X
[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dX]

# Chinese mobile phone (手机号): 1[3-9] followed by 9 digits
1[3-9]\d{9}

# International phone (带国家码): +[country][number]
\+[1-9]\d{6,14}

# Email address
[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}

# Passport number (护照号): E/G/D + 8 digits (China), or generic
[EGD]\d{8}|[A-Z]{1,2}\d{6,9}

# Bank card number (银行卡号): 16-19 digits
[3-9]\d{15,18}

# Name patterns (中文姓名): 2-4 Chinese characters
[一-龥]{2,4}

# Home address keywords (住址关键词)
(省|市|区|县|街道|路|号|室|楼|栋|单元|弄|巷|镇|乡)

# IPv4 internal address leak
(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})
EOF
```

## Phase 1: Endpoint collection

```bash
# Collect all API endpoints to scan (from previous recon or manual list)
TARGET="https://api.target.example.com"
SESSION="<your-session-cookie>"

# If katana/bbot recon already ran, extract API endpoints
grep -E "^https?://${TARGET#https://}" /app/data/*/katana*.txt 2>/dev/null | sort -u > /tmp/endpoints.txt

# Manually add known high-value endpoints
cat >> /tmp/endpoints.txt << EOF
${TARGET}/api/user/me
${TARGET}/api/profile
${TARGET}/api/account/settings
${TARGET}/api/users/list
${TARGET}/api/orders
${TARGET}/api/contacts
${TARGET}/api/search/users?q=test
${TARGET}/api/members
${TARGET}/api/kyc/status
${TARGET}/api/notifications
EOF

wc -l /tmp/endpoints.txt
```

## Phase 2: Automated PII pattern scan across endpoints

```bash
# Scan each endpoint and check response for PII patterns
SESSION="<your-session-cookie>"
FINDINGS_FILE="/tmp/pii_findings.txt"
> "$FINDINGS_FILE"

while IFS= read -r url; do
  response=$(curl -s "$url" -H "Cookie: session=${SESSION}" -H "Accept: application/json" --max-time 10)
  
  # Check each PII pattern
  # Chinese ID card
  if echo "$response" | grep -qoP '[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]'; then
    match=$(echo "$response" | grep -oP '[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]' | head -1)
    masked="${match:0:6}****${match: -4}"
    echo "ID_CARD | $url | $masked" | tee -a "$FINDINGS_FILE"
  fi
  
  # Chinese phone number
  if echo "$response" | grep -qoP '1[3-9]\d{9}'; then
    match=$(echo "$response" | grep -oP '1[3-9]\d{9}' | head -1)
    masked="${match:0:3}****${match: -4}"
    echo "PHONE | $url | $masked" | tee -a "$FINDINGS_FILE"
  fi
  
  # Email address
  if echo "$response" | grep -qoP '[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'; then
    match=$(echo "$response" | grep -oP '[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}' | grep -v "example\|test\|placeholder" | head -1)
    [ -n "$match" ] && echo "EMAIL | $url | ${match%%@*:0:3}***@${match#*@}" | tee -a "$FINDINGS_FILE"
  fi
  
  # Passport number
  if echo "$response" | grep -qoP '[EGD]\d{8}'; then
    match=$(echo "$response" | grep -oP '[EGD]\d{8}' | head -1)
    echo "PASSPORT | $url | ${match:0:2}****${match: -2}" | tee -a "$FINDINGS_FILE"
  fi
  
  # Bank card
  if echo "$response" | grep -qoP '[3-9]\d{15,18}'; then
    match=$(echo "$response" | grep -oP '[3-9]\d{15,18}' | head -1)
    echo "BANK_CARD | $url | ${match:0:4}****${match: -4}" | tee -a "$FINDINGS_FILE"
  fi

done < /tmp/endpoints.txt

echo "=== PII Scan Results ==="
cat "$FINDINGS_FILE"
echo "Total findings: $(wc -l < "$FINDINGS_FILE")"
```

## Phase 3: JSON field-level PII scan

For APIs returning JSON, scan field names and values:

```bash
SESSION="<your-session-cookie>"

scan_json_pii() {
  local url="$1"
  local response
  response=$(curl -s "$url" -H "Cookie: session=${SESSION}" -H "Accept: application/json" --max-time 10)
  
  # Check for PII field names in JSON keys
  pii_fields=$(echo "$response" | python3 -c "
import sys, json, re
try:
    data = json.loads(sys.stdin.read())
except:
    sys.exit(0)

def flatten(obj, prefix=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f'{prefix}.{k}' if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:3]):
            flatten(v, f'{prefix}[{i}]')
    else:
        key_lower = prefix.lower()
        pii_keys = ['phone','mobile','tel','email','mail','id_card','idcard','national_id','nationalid',
                    'passport','name','fullname','full_name','address','birthday','birth_date','dob',
                    'gender','bank','card_number','ssn','tax_id','id_number','contact','real_name',
                    'realname','身份证','手机','邮箱','姓名','住址','护照']
        for pk in pii_keys:
            if pk in key_lower and str(obj) not in ['', 'null', 'None', '0', 'false']:
                print(f'FIELD:{prefix} = {str(obj)[:20]}...' if len(str(obj)) > 20 else f'FIELD:{prefix} = {obj}')
                break

flatten(data)
" 2>/dev/null)
  
  if [ -n "$pii_fields" ]; then
    echo "=== $url ==="
    echo "$pii_fields"
  fi
}

# Run on all endpoints
while IFS= read -r url; do
  scan_json_pii "$url"
done < /tmp/endpoints.txt
```

## Phase 4: Unauthenticated scan (critical check)

```bash
# Same scan without session cookie — any PII returned = critical
while IFS= read -r url; do
  response=$(curl -s "$url" --max-time 10)
  
  if echo "$response" | grep -qoP '1[3-9]\d{9}|[1-9]\d{5}(19|20)\d{2}\d{6}[\dXx]|[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}'; then
    echo "UNAUTHENTICATED PII LEAK: $url"
    echo "$response" | grep -oP '1[3-9]\d{9}|[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}' | head -3
  fi
done < /tmp/endpoints.txt
```

## Phase 5: JavaScript file PII scan

```bash
# JS bundles often contain hardcoded test data, phone numbers, or emails
JS_DIR="/tmp/js_files"
mkdir -p "$JS_DIR"

# Download JS files discovered during recon
curl -s "https://target.example.com/" | grep -oP 'src="([^"]+\.js)"' | cut -d'"' -f2 | while read js; do
  fname=$(echo "$js" | md5sum | cut -d' ' -f1).js
  curl -s "https://target.example.com$js" -o "${JS_DIR}/${fname}"
done

# Scan all JS for PII patterns
grep -rP '1[3-9]\d{9}' "$JS_DIR/" | head -5
grep -rP '[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}' "$JS_DIR/" | grep -v "example\|test\|placeholder" | head -5
grep -rP '[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]' "$JS_DIR/" | head -5
```

## Phase 6: Search endpoint PII enumeration

```bash
# Search endpoints that return other users' PII in results
SESSION="<your-session-cookie>"

SEARCH_ENDPOINTS=(
  "/api/search/users?q="
  "/api/users/search?keyword="
  "/api/members?name="
  "/api/contacts/search?q="
  "/api/lookup?phone="
  "/api/find?email="
)

SEARCH_TERMS=("test" "a" "wang" "li" "zhang" "user")

for endpoint in "${SEARCH_ENDPOINTS[@]}"; do
  for term in "${SEARCH_TERMS[@]}"; do
    response=$(curl -s "https://target.example.com${endpoint}${term}" \
      -H "Cookie: session=${SESSION}" --max-time 10)
    
    if echo "$response" | grep -qP '1[3-9]\d{9}|[a-zA-Z0-9._%+\-]+@'; then
      echo "SEARCH PII LEAK: ${endpoint}${term}"
      echo "$response" | python3 -m json.tool 2>/dev/null | grep -E "phone|email|mobile|name" | head -5
      break
    fi
  done
done
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| curl + grep -P | Regex PII pattern matching in responses | Always available |
| python3 | JSON field traversal and PII detection | Always available |
| gf | Predefined PII/sensitive data pattern matching | `gf pii <file>` |
| nuclei | Template-based PII exposure scanning | `nuclei -t exposures/` |
| ripgrep (rg) | Fast pattern search across multiple files | Available in image |

## Completion self-check

- [ ] All known API endpoints were scanned with authenticated session.
- [ ] JSON field names were checked for PII keys (phone, email, id_card, name, address, passport).
- [ ] Same endpoints were tested without authentication (unauthenticated PII = Critical).
- [ ] JavaScript files were downloaded and scanned for embedded PII patterns.
- [ ] Search/lookup endpoints were tested with common terms.
- [ ] All findings record endpoint URL, field name, and masked value only — no full PII stored.
- [ ] Every endpoint returning PII is queued for IDOR testing via pii-exposure skill.
