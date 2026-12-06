---
name: pii-scan
description: "Invoke this skill when the task is automatically scanning HTTP API responses, web pages, and JavaScript files across multiple endpoints to detect exposed Personally Identifiable Information using regex pattern matching: national ID numbers (US SSN, UK NI, Singapore NRIC, Indonesia NIK, Malaysia IC, India Aadhaar, China 身份证, South Korea, Taiwan, etc.), international phone numbers, email addresses, passport numbers, bank card numbers, full names, home addresses, and other global PII patterns. Used for rapid surface-wide PII detection before deep IDOR testing. Bug bounty and authorized engagement use only."
---

# Automated Global PII Pattern Scanning

Under an **authorized** engagement, automatically scan API endpoints, web pages, and JavaScript files for responses containing real PII patterns from any country. This skill finds which endpoints are leaking sensitive personal data before deep IDOR testing begins. Stop after recording one confirming match per endpoint — the finding is the leaking endpoint, not the data.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Scanning endpoints with your own authenticated session and recording which return PII patterns | Storing or extracting real users' PII beyond the evidence record |
| Recording the endpoint URL, field name, and masked value as proof | Saving full PII values or building lists of users' personal data |
| Testing up to 50 endpoints per scan run | Running automated scans against endpoints outside the authorized scope |

## Global PII Regex Patterns

```bash
# Write all patterns to a reusable file
python3 - << 'EOF'
import json

patterns = {
    # === PHONE NUMBERS ===
    "phone_intl":       r"\+[1-9]\d{6,14}",                              # International E.164 format
    "phone_cn":         r"(?<!\d)1[3-9]\d{9}(?!\d)",                     # China 手机号
    "phone_us":         r"(?<!\d)(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)",  # US/Canada
    "phone_id":         r"(?<!\d)(\+62|62|0)[2-9]\d{7,11}(?!\d)",        # Indonesia
    "phone_my":         r"(?<!\d)(\+60|60|0)[1-9]\d{7,9}(?!\d)",         # Malaysia
    "phone_sg":         r"(?<!\d)(\+65|65)?[689]\d{7}(?!\d)",            # Singapore
    "phone_in":         r"(?<!\d)(\+91|91|0)?[6-9]\d{9}(?!\d)",          # India
    "phone_uk":         r"(?<!\d)(\+44|44|0)7\d{9}(?!\d)",               # UK mobile
    "phone_au":         r"(?<!\d)(\+61|61|0)[23478]\d{8}(?!\d)",         # Australia

    # === NATIONAL ID NUMBERS ===
    "id_cn":            r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]",  # China 身份证
    "id_us_ssn":        r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",               # US SSN
    "id_uk_ni":         r"[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]",              # UK National Insurance
    "id_sg_nric":       r"[STFGM]\d{7}[A-Z]",                            # Singapore NRIC/FIN
    "id_id_nik":        r"(?<!\d)\d{6}(0[1-9]|[12]\d|[46][1-9]|[35]\d|[67][01])\d{6}(?!\d)",  # Indonesia NIK 16 digits
    "id_my_ic":         r"(?<!\d)\d{6}-\d{2}-\d{4}(?!\d)",               # Malaysia IC (YYMMDD-PB-XXXX)
    "id_in_aadhaar":    r"(?<!\d)[2-9]\d{3}\s?\d{4}\s?\d{4}(?!\d)",      # India Aadhaar 12 digits
    "id_kr":            r"(?<!\d)\d{6}-[1-4]\d{6}(?!\d)",                # South Korea RRN
    "id_tw":            r"[A-Z][12]\d{8}",                                # Taiwan National ID
    "id_vn":            r"(?<!\d)\d{9}(?!\d)|(?<!\d)\d{12}(?!\d)",       # Vietnam CCCD/CMND
    "id_ph":            r"(?<!\d)\d{2}-\d{7}-\d(?!\d)",                  # Philippines SSS
    "id_th":            r"(?<!\d)\d{13}(?!\d)",                           # Thailand National ID

    # === PASSPORT NUMBERS ===
    "passport_cn":      r"[EGD]\d{8}",                                   # China passport
    "passport_us":      r"[A-Z]\d{8}",                                    # US passport
    "passport_uk":      r"[0-9]{9}",                                      # UK passport (9 digits)
    "passport_generic": r"[A-Z]{1,2}\d{6,9}",                            # Generic passport

    # === EMAIL ===
    "email":            r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",

    # === BANK / PAYMENT ===
    "bank_card":        r"(?<!\d)[3-9]\d{15,18}(?!\d)",                  # Bank card 16-19 digits
    "bank_card_visa":   r"4\d{15}",                                       # Visa
    "bank_card_mc":     r"5[1-5]\d{14}",                                  # Mastercard
    "bank_card_amex":   r"3[47]\d{13}",                                   # Amex (15 digits)

    # === DATE OF BIRTH ===
    "dob":              r"(19|20)\d{2}[-/](0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])",  # YYYY-MM-DD / YYYY/MM/DD

    # === INTERNAL IP (should not appear in API responses) ===
    "internal_ip":      r"(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})",
}

for name, pattern in patterns.items():
    print(f"{name}: {pattern}")
EOF
```

## Phase 1: Endpoint collection

```bash
TARGET="https://api.target.example.com"
SESSION="<your-session-cookie>"

# High-value endpoints to always test
cat > /tmp/endpoints.txt << EOF
${TARGET}/api/user/me
${TARGET}/api/profile
${TARGET}/api/account
${TARGET}/api/account/settings
${TARGET}/api/users
${TARGET}/api/users/list
${TARGET}/api/members
${TARGET}/api/contacts
${TARGET}/api/orders
${TARGET}/api/kyc/status
${TARGET}/api/notifications
${TARGET}/api/search/users?q=test
${TARGET}/api/admin/users
${TARGET}/api/v1/user
${TARGET}/api/v2/user
${TARGET}/user/profile
${TARGET}/account/info
EOF

# Merge with any endpoints discovered by bbot/katana
find /app/data -name "*.txt" 2>/dev/null | xargs grep -h "^https\?://" 2>/dev/null | sort -u >> /tmp/endpoints.txt
sort -u /tmp/endpoints.txt -o /tmp/endpoints.txt
wc -l /tmp/endpoints.txt
```

## Phase 2: Automated PII scan across all endpoints

```bash
SESSION="<your-session-cookie>"
FINDINGS="/tmp/pii_findings.txt"
> "$FINDINGS"

python3 - << 'PYEOF'
import subprocess, json, re, sys

SESSION = "<your-session-cookie>"
TARGET = "https://api.target.example.com"

PATTERNS = {
    "PHONE_INTL":    r"\+[1-9]\d{6,14}",
    "PHONE_CN":      r"(?<!\d)1[3-9]\d{9}(?!\d)",
    "PHONE_US":      r"(?<!\d)(\+1[\-.\s]?)?\(?\d{3}\)?[\-.\s]?\d{3}[\-.\s]?\d{4}(?!\d)",
    "PHONE_ID":      r"(?<!\d)(\+62|62|0)[2-9]\d{7,11}(?!\d)",
    "PHONE_MY":      r"(?<!\d)(\+60|60|0)[1-9]\d{7,9}(?!\d)",
    "PHONE_SG":      r"(?<!\d)(\+65|65)?[689]\d{7}(?!\d)",
    "PHONE_IN":      r"(?<!\d)(\+91|91|0)?[6-9]\d{9}(?!\d)",
    "ID_CN":         r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]",
    "ID_SSN":        r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",
    "ID_UK_NI":      r"[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]",
    "ID_SG_NRIC":    r"[STFGM]\d{7}[A-Z]",
    "ID_ID_NIK":     r"(?<!\d)\d{16}(?!\d)",
    "ID_MY_IC":      r"(?<!\d)\d{6}-\d{2}-\d{4}(?!\d)",
    "ID_IN_AADHAAR": r"(?<!\d)[2-9]\d{3}\s?\d{4}\s?\d{4}(?!\d)",
    "ID_KR":         r"(?<!\d)\d{6}-[1-4]\d{6}(?!\d)",
    "ID_TW":         r"[A-Z][12]\d{8}",
    "PASSPORT_CN":   r"[EGD]\d{8}",
    "PASSPORT_US":   r"[A-Z]\d{8}",
    "PASSPORT_GEN":  r"[A-Z]{1,2}\d{6,9}",
    "EMAIL":         r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    "BANK_CARD":     r"(?<!\d)4\d{15}|5[1-5]\d{14}|3[47]\d{13}|[3-9]\d{15,18}(?!\d)",
    "DOB":           r"(19|20)\d{2}[-/](0[1-9]|1[0-2])[-/](0[1-9]|[12]\d|3[01])",
    "INTERNAL_IP":   r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}",
}

# PII field names to watch for in JSON keys
PII_FIELD_KEYS = [
    "phone","mobile","tel","telephone","cellphone","contact_number",
    "email","mail","e_mail","email_address",
    "id_card","idcard","national_id","nationalid","id_number","identity",
    "ssn","social_security","nin","nric","nik","aadhaar","passport",
    "name","fullname","full_name","real_name","first_name","last_name","given_name","surname",
    "address","street","city","zip","postal","province","state","country",
    "dob","birthday","birth_date","date_of_birth","birthdate","age",
    "gender","sex","race","ethnicity","religion","nationality",
    "bank_account","bank_card","card_number","account_number","iban","routing",
    "tax_id","tax_number","vat","company_id",
    # Non-English common fields
    "手机","电话","邮箱","邮件","身份证","姓名","地址","生日","护照","银行卡",
]

SKIP_VALUES = {"", "null", "none", "0", "false", "true", "undefined", "example", "test", "placeholder"}

def mask(val):
    s = str(val)
    if len(s) <= 6: return s[:2] + "***"
    return s[:3] + "***" + s[-3:]

def scan_json_fields(obj, url, findings, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else k
            k_lower = k.lower().replace("-","_")
            if any(pk in k_lower for pk in PII_FIELD_KEYS):
                val = str(v).strip()
                if val.lower() not in SKIP_VALUES and len(val) > 3:
                    findings.append(f"PII_FIELD | {url} | {path} = {mask(val)}")
            scan_json_fields(v, url, findings, path)
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:5]):
            scan_json_fields(item, url, findings, f"{prefix}[{i}]")

with open("/tmp/endpoints.txt") as f:
    endpoints = [l.strip() for l in f if l.strip()]

all_findings = []

for url in endpoints:
    try:
        result = subprocess.run(
            ["curl", "-s", "-m", "10", url,
             "-H", f"Cookie: session={SESSION}",
             "-H", "Accept: application/json"],
            capture_output=True, text=True, timeout=15
        )
        body = result.stdout
        if not body:
            continue

        # Regex pattern scan
        for ptype, pattern in PATTERNS.items():
            matches = re.findall(pattern, body)
            # Filter obvious false positives
            real_matches = []
            for m in matches:
                val = m if isinstance(m, str) else m[0]
                if ptype == "EMAIL" and any(x in val for x in ["example","test","placeholder","domain","email@"]):
                    continue
                real_matches.append(val)
            if real_matches:
                all_findings.append(f"{ptype} | {url} | {mask(real_matches[0])}")

        # JSON field name scan
        try:
            data = json.loads(body)
            scan_json_fields(data, url, all_findings)
        except:
            pass

    except Exception as e:
        pass

# Deduplicate and print
seen = set()
with open("/tmp/pii_findings.txt", "w") as f:
    for finding in all_findings:
        if finding not in seen:
            seen.add(finding)
            print(finding)
            f.write(finding + "\n")

print(f"\nTotal: {len(seen)} findings across {len(endpoints)} endpoints")
PYEOF
```

## Phase 3: Unauthenticated scan (critical — no session needed)

```bash
# Same scan without any session cookie
# Any PII returned = Critical finding

python3 - << 'PYEOF'
import subprocess, re

PATTERNS = {
    "PHONE_INTL":  r"\+[1-9]\d{6,14}",
    "ID_CN":       r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]",
    "ID_SSN":      r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",
    "ID_SG_NRIC":  r"[STFGM]\d{7}[A-Z]",
    "ID_ID_NIK":   r"(?<!\d)\d{16}(?!\d)",
    "EMAIL":       r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    "BANK_CARD":   r"4\d{15}|5[1-5]\d{14}|3[47]\d{13}",
}

with open("/tmp/endpoints.txt") as f:
    endpoints = [l.strip() for l in f if l.strip()]

for url in endpoints:
    try:
        result = subprocess.run(
            ["curl", "-s", "-m", "10", url, "-H", "Accept: application/json"],
            capture_output=True, text=True, timeout=15
        )
        body = result.stdout
        for ptype, pat in PATTERNS.items():
            if re.search(pat, body):
                match = re.search(pat, body).group()
                print(f"[CRITICAL UNAUTHENTICATED] {ptype} | {url} | {match[:4]}***")
    except:
        pass
PYEOF
```

## Phase 4: Search endpoint enumeration

```bash
SESSION="<your-session-cookie>"
TARGET="https://api.target.example.com"

# Common search endpoints that may return other users' PII
SEARCH_PATHS=(
    "/api/search/users?q="
    "/api/users/search?keyword="
    "/api/members?name="
    "/api/contacts?q="
    "/api/lookup?phone="
    "/api/find?email="
    "/api/user/lookup?identifier="
    "/api/check?email="
    "/api/check?phone="
)
TERMS=("a" "test" "admin" "user" "1" "+1" "0")

for path in "${SEARCH_PATHS[@]}"; do
    for term in "${TERMS[@]}"; do
        response=$(curl -s "${TARGET}${path}${term}" \
            -H "Cookie: session=${SESSION}" -H "Accept: application/json" --max-time 8)
        
        if echo "$response" | python3 -c "
import sys, re, json
body = sys.stdin.read()
pii = re.search(r'\+[1-9]\d{6,14}|1[3-9]\d{9}|\d{3}-\d{2}-\d{4}|[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', body)
if pii: print(pii.group()[:6]+'***'); sys.exit(0)
sys.exit(1)
" 2>/dev/null; then
            echo "SEARCH PII LEAK: ${TARGET}${path}${term}"
        fi
    done
done
```

## Phase 5: JavaScript / source file scan

```bash
TARGET="https://target.example.com"

# Download and scan JS bundles for embedded PII
curl -s "$TARGET" | grep -oP 'src="([^"]+\.js[^"]*)"' | sed 's/src="//;s/"//' | while read jspath; do
    jsurl="${TARGET}${jspath}"
    curl -s "$jsurl" --max-time 15 | python3 -c "
import sys, re
body = sys.stdin.read()
pats = {
    'EMAIL':    r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
    'PHONE':    r'\+[1-9]\d{8,13}',
    'ID_CN':    r'[1-9]\d{5}(19|20)\d{2}\d{6}[\dXx]',
    'API_KEY':  r'(?i)(api_key|apikey|secret|token)\s*[=:]\s*[\"'"'"'][A-Za-z0-9/+]{20,}[\"'"'"']',
}
url = sys.argv[1] if len(sys.argv) > 1 else 'unknown'
for ptype, pat in pats.items():
    m = re.search(pat, body)
    if m:
        val = m.group()
        if ptype == 'EMAIL' and any(x in val for x in ['example','test','placeholder']):
            continue
        print(f'{ptype} in JS: {url} → {val[:6]}***')
" "$jsurl" 2>/dev/null
done
```

## Phase 6: Export and report results

```bash
# Summarize findings by severity
echo "=== PII Scan Summary ==="
echo ""
echo "Critical (national IDs / passports / bank cards):"
grep -E "ID_CN|ID_SSN|ID_UK|ID_SG|ID_ID|ID_MY|ID_IN|ID_KR|ID_TW|PASSPORT|BANK_CARD" /tmp/pii_findings.txt

echo ""
echo "High (phone numbers):"
grep "PHONE" /tmp/pii_findings.txt

echo ""
echo "Medium (email addresses / DOB):"
grep -E "EMAIL|DOB" /tmp/pii_findings.txt

echo ""
echo "Unauthenticated leaks:"
grep "UNAUTHENTICATED" /tmp/pii_findings.txt

echo ""
echo "PII field name leaks (compare with UI):"
grep "PII_FIELD" /tmp/pii_findings.txt

echo ""
echo "Total unique endpoints leaking PII:"
grep -v "^$" /tmp/pii_findings.txt | awk -F'|' '{print $2}' | sort -u | wc -l
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| python3 + re | Multi-pattern regex scanning across all responses | Always available |
| curl | Fetch API responses for scanning | Always available |
| gf | Pattern-based grep: `gf pii response.txt` | Available after rebuild |
| nuclei | Template-based PII exposure scanning | `nuclei -t exposures/ -t misconfiguration/` |
| ripgrep (rg) | Fast multi-file PII pattern search | `rg -oP '<pattern>' /tmp/js_files/` |

## PII Types Covered

| PII Type | Countries/Regions |
|----------|------------------|
| National ID number | China, US, UK, Singapore, Indonesia, Malaysia, India, South Korea, Taiwan, Vietnam, Philippines, Thailand |
| Mobile phone number | International E.164, China, US, Indonesia, Malaysia, Singapore, India, UK, Australia |
| Email address | Global |
| Passport number | China, US, UK, Generic |
| Bank card number | Visa, Mastercard, Amex, Global |
| Date of birth | Global (YYYY-MM-DD format) |
| Internal IP address | RFC1918 ranges |
| PII field names in JSON | Global (multilingual key detection) |

## Completion self-check

- [ ] All known API endpoints were scanned with authenticated session.
- [ ] JSON field names were checked for PII keys across all languages.
- [ ] Same endpoints were tested without authentication (unauthenticated PII = Critical).
- [ ] Search/lookup endpoints were tested with common search terms.
- [ ] JavaScript bundle files were downloaded and scanned.
- [ ] Findings are sorted by severity; each records endpoint URL, PII type, and masked value only.
- [ ] Every endpoint returning PII is queued for IDOR testing via pii-exposure skill.
- [ ] No real user data stored beyond the evidence record.
