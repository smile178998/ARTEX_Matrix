---
name: pii-exposure
description: "Invoke this skill when the task is finding vulnerabilities that expose users' Personally Identifiable Information (PII) on an authorized target: uploaded identity documents (ID cards, passports, licenses), phone numbers, email addresses, home addresses, dates of birth, payment info, and other sensitive personal data exposed through IDOR on file endpoints, over-permissive API responses, unauthenticated search/lookup endpoints, insecure export functions, or misconfigured object storage. Bug bounty and authorized engagement use only."
---

# PII Exposure Vulnerability Testing

Under an **authorized** engagement, find vulnerabilities that allow an attacker to access other users' personally identifiable information — identity documents, phone numbers, email addresses, addresses, and similar sensitive data. The standing finding quality gates and the adversarial gate apply throughout. Proof uses your own two test accounts or a single non-sensitive confirming response — never download, store, or enumerate real user PII beyond the minimum needed to prove the vulnerability boundary is broken.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Proving file IDOR with two test accounts you control (account A accesses account B's uploaded file) | Accessing or downloading real users' identity documents, ID cards, or passports |
| Reading one API response that reveals a real user's phone/email to prove over-exposure | Enumerating or bulk-collecting real users' contact information |
| Demonstrating a search endpoint leaks PII with a single confirming query | Scraping user data or building lists of real users' PII |
| Confirming an export endpoint returns another user's data with your own test session | Downloading full data exports containing real user records |
| Reporting that a storage URL is unauthenticated by fetching one test file you uploaded | Fetching other users' uploaded documents from storage |

Stop as soon as one record proves the boundary is broken. The finding is the vulnerability, not the data.

## Phase 1: PII surface mapping

Identify every endpoint that handles personal data:

- [ ] **File upload and retrieval endpoints**: profile photo, avatar, KYC document upload (ID card, passport, driver's license, proof of address), contract upload, invoice upload. Note the URL pattern of returned file links — `GET /uploads/<uuid>/id_card.jpg`, `GET /api/documents/<id>`, `GET /files/<user_id>/<filename>`.
- [ ] **Profile and account API endpoints**: `GET /api/user/<id>`, `GET /api/profile`, `GET /api/account/settings` — check every field returned, not just what the UI renders.
- [ ] **Search and lookup endpoints**: user search by name/phone/email, customer lookup in admin panels, friend/contact search, "find by phone number" features.
- [ ] **Export and download endpoints**: "Export my data", "Download CSV", "Export report", invoice/statement download, audit log export.
- [ ] **Notification and messaging endpoints**: endpoints that return recipient phone numbers, email addresses, or contact details in their response payload.
- [ ] **Admin and support panel endpoints**: even if behind an auth wall, check whether the auth boundary is enforced (see api-security BFLA phase).
- [ ] **Third-party integration callbacks**: webhook payloads, payment gateway callbacks, KYC provider callbacks — may carry PII in the body.

## Phase 2: file and document IDOR testing

For every file/document endpoint identified in Phase 1:

**Step 1 — Understand the URL structure:**
```
/uploads/2847/passport.jpg          → sequential numeric ID
/api/documents/a3f9c2d1-...         → UUID
/files/user_12345/kyc_front.png     → user ID in path
/api/kyc/<token>                    → opaque token
/storage/documents?key=abc123       → query parameter key
```

**Step 2 — Test with two accounts (attacker A, victim B):**
```bash
# 1. Upload a test file with account B (victim)
# Note the returned file URL or document ID

# 2. With account A's session, attempt to access B's file URL
curl -s "https://target.example.com/api/documents/<B_doc_id>" \
  -H "Cookie: session=<A_session>" \
  -o response_body.bin -w "%{http_code}"

# 3. If 200 and the file is returned → IDOR confirmed
# Record: A's request (with A's session cookie), B's document ID, 200 response
# Do NOT open/read the file content beyond confirming it is B's document
```

**Step 3 — Sequential ID enumeration check (if IDs are numeric):**
```bash
# Check if IDs are sequential and predictable
# Upload a file with your test account, note the returned ID (e.g., 1042)
# Check neighboring IDs: 1041, 1040, 1039
curl -sI "https://target.example.com/uploads/1041/document.jpg" \
  -H "Cookie: session=<your_session>" | grep "^HTTP"
# A 200 response from a neighboring ID confirms sequential IDOR
# Record the HTTP response headers as evidence — do not download the content
```

**Step 4 — Token/UUID predictability:**
```bash
# Collect 5 document tokens from your own test uploads
# Check for patterns: timestamp-based, sequential UUID versions, non-random suffixes
# A predictable token is itself a finding (insecure direct object reference)
```

**Step 5 — Storage URL authentication:**
```bash
# If the file URL is a direct cloud storage link (S3, GCS, Azure):
# Test the URL without your session cookie — does it still return the file?
curl -s "https://target-uploads.s3.amazonaws.com/kyc/1041/passport.jpg" \
  -o /dev/null -w "%{http_code}"
# 200 without credentials → unauthenticated storage access (critical)
# Combine with cloud-exposure skill for full analysis
```

## Phase 3: API response over-exposure (PII in fields)

For every profile/account endpoint, compare what the API returns against what the UI shows:

```bash
# Fetch your own profile via the API
curl -s "https://api.target.example.com/v1/user/me" \
  -H "Cookie: session=<your_session>" | jq .

# Common over-exposed fields to look for:
# - full_phone_number (UI shows ***1234, API returns +8613812345678)
# - email (UI shows u***@***.com, API returns full address)
# - id_number (national ID / SSN — should never appear in API response)
# - date_of_birth (may be hidden in UI but present in JSON)
# - home_address, shipping_address (full address vs. partial display)
# - bank_account, card_last4 (more digits than UI shows)
# - ip_address, device_fingerprint (tracking data)
# - internal_user_id, admin_notes (fields not meant for users)
```

**Cross-account API test (IDOR on profile endpoint):**
```bash
# With account A, access account B's profile by substituting B's user ID
curl -s "https://api.target.example.com/v1/user/<B_user_id>" \
  -H "Cookie: session=<A_session>" | jq '{phone, email, id_card, address}'
# If PII fields are returned for another user → IDOR + PII exposure (critical)
```

**HTTP method swap:**
```bash
# Some endpoints hide PII on GET but expose it on POST or PUT
curl -X POST "https://api.target.example.com/v1/user/<id>" \
  -H "Cookie: session=<A_session>" \
  -H "Content-Type: application/json" -d '{}'
```

## Phase 4: search and lookup endpoint enumeration

```bash
# Test user search endpoints for PII leakage
curl -s "https://target.example.com/api/search/users?q=test" \
  -H "Cookie: session=<your_session>" | jq '.[0]'
# Check: does the search result include phone, email, full name, avatar URL for other users?

# Phone number lookup (if the app has "find friends by phone" or "verify phone")
curl -s "https://api.target.example.com/v1/user/lookup" \
  -H "Cookie: session=<your_session>" \
  -H "Content-Type: application/json" \
  -d '{"phone": "13800000000"}'
# If this returns user details (name, avatar, ID) for a phone you do not own → PII enumeration

# Email lookup
curl -s "https://api.target.example.com/v1/user/lookup" \
  -H "Cookie: session=<your_session>" \
  -d '{"email": "test@example.com"}'

# Rate limiting check on lookup: send 5 requests with different values
# No rate limit on a lookup endpoint that returns PII = enumeration vector
# Report: the lookup mechanism and rate-limit absence; do NOT enumerate real users
```

**Unauthenticated search:**
```bash
# Test the same endpoints without any session cookie
curl -s "https://target.example.com/api/search/users?q=test"
# 200 with user data and no auth → critical unauthenticated PII exposure
```

## Phase 5: export and bulk download endpoints

```bash
# Test export endpoints with your own account first
curl -s "https://target.example.com/api/account/export" \
  -H "Cookie: session=<your_session>" -o my_export.json

# Check export format: does it include fields not visible in the UI?
jq 'keys' my_export.json

# IDOR on export: substitute another user's ID in the export request
curl -s "https://target.example.com/api/account/<B_user_id>/export" \
  -H "Cookie: session=<A_session>" -o test_export.json
# If 200 and returns B's data → export IDOR (critical)

# Insecure export token: if export generates a download link
# /api/export/download?token=abc123
# Test whether the token is bound to the requesting user's session
curl -s "https://target.example.com/api/export/download?token=<B_token>" \
  # without any session cookie — if 200, token is not session-bound
```

## Phase 6: KYC and identity verification flow

KYC (Know Your Customer) flows handle the most sensitive documents (ID cards, passports, selfies with ID). Test specifically:

- [ ] **Document upload endpoint**: what URL is returned after upload? Is it a direct S3/GCS URL or a proxied endpoint requiring auth?
- [ ] **Document review endpoint** (admin): does the KYC review panel require a separate admin role, or can any authenticated user access it?
- [ ] **Document status endpoint**: `GET /api/kyc/status` — does it return the document URL or the document content in the response?
- [ ] **Document re-submission**: can you overwrite another user's KYC document by submitting to their user ID?
- [ ] **Verification callback**: does the KYC provider's callback URL include document details in the payload? Is the callback unauthenticated?

```bash
# After uploading your own test KYC document, check the returned URL type
curl -s -X POST "https://target.example.com/api/kyc/upload" \
  -H "Cookie: session=<your_session>" \
  -F "document=@test_id.jpg;type=image/jpeg" \
  -F "type=id_card_front"
# Check: is the response URL a temporary signed URL, a proxied authenticated URL,
# or a permanent unauthenticated storage URL?
```

## Phase 7: response field comparison checklist

For each API endpoint that handles user data, compare:

| Data type | UI display | API response | Finding if API exposes more |
|-----------|-----------|--------------|---------------------------|
| Phone number | `+86 138****5678` | Full number | Over-exposure (Medium) |
| Email | `u***@gmail.com` | Full address | Over-exposure (Low–Medium) |
| National ID / SSN | Not shown | Any digits | Critical PII exposure |
| Home address | City only | Full address | Over-exposure (Medium) |
| Date of birth | Age only | Full DOB | Over-exposure (Low) |
| Bank account | Last 4 digits | Full number | Critical financial PII |
| Uploaded document | "Verified ✓" | Document URL | Depends on URL auth |
| Internal notes | Not shown | Admin notes | Information disclosure |

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| curl + jq | API response field comparison, IDOR testing | Always available |
| ffuf | File endpoint ID enumeration (sequential numeric IDs) | Use low rate; `--rate 5` |
| nuclei | Unauthenticated file/API exposure templates | `nuclei -t exposures/` |
| httpx | Bulk URL authentication check for storage links | Available in image |
| Burp Suite (if available) | Automated IDOR scanning with two sessions (Autorize) | Reference if available |

## Completion self-check

- [ ] Every file upload endpoint was tested for IDOR with two test accounts.
- [ ] Storage URLs returned after file upload were tested without session cookies.
- [ ] Every profile/account API response was compared field-by-field against the UI.
- [ ] Cross-account profile API access was tested (account A accessing account B's endpoint).
- [ ] Search and lookup endpoints were tested for unauthenticated access and PII in results.
- [ ] Export endpoints were tested for IDOR and session-binding of download tokens.
- [ ] KYC/document endpoints received dedicated testing for URL authentication.
- [ ] Every confirmed finding uses the minimum confirming evidence (one record, not bulk data).
- [ ] No real user's documents, phone numbers, or emails were stored beyond the evidence record.
