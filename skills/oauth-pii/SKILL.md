---
name: oauth-pii
description: "Invoke this skill when the target uses OAuth 2.0 or OpenID Connect (OIDC) and the task is finding PII exposure or account takeover vulnerabilities: ID token PII over-exposure (email, phone, address claims), UserInfo endpoint returning sensitive fields, implicit flow token leakage in URL/Referer, redirect_uri manipulation for authorization code theft, missing PKCE enabling code interception, account linking without identity verification exposing other users' data, and open redirect in OAuth flows. Bug bounty and authorized engagement use only."
---

# OAuth 2.0 / OIDC PII Exposure and Account Takeover

Under an **authorized** engagement, find OAuth and OpenID Connect vulnerabilities that expose users' personally identifiable information or allow account takeover via token theft. OIDC is designed to carry user identity claims including email, phone, address, and date of birth — when misconfigured, these flow unprotected into URLs, Referer headers, logs, and cross-origin responses. Prove each finding with your own test accounts; do not intercept or use tokens belonging to real users.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Requesting scopes beyond your app's registered scopes to test over-permissioning | Stealing or using real users' authorization codes or access tokens |
| Decoding your own ID token claims to check PII over-exposure | Intercepting other users' OAuth flows |
| Testing redirect_uri manipulation with a collaborator you control | Registering new OAuth apps that could be used to phish real users |
| Account linking attack using two test accounts you control | Linking real users' accounts or accessing real users' data |

## Phase 1: OAuth / OIDC flow discovery

```bash
# Discover OIDC configuration (standardized endpoint)
curl -s "https://target.example.com/.well-known/openid-configuration" | jq .
curl -s "https://accounts.target.example.com/.well-known/openid-configuration" | jq .

# Key fields to extract:
# - authorization_endpoint
# - token_endpoint
# - userinfo_endpoint
# - scopes_supported
# - claims_supported (lists all PII claims the IdP can return)
# - response_types_supported (includes "token" = implicit flow supported)

# Enumerate supported scopes
curl -s "https://target.example.com/.well-known/openid-configuration" | jq '.scopes_supported'
# Look for: profile, email, phone, address, openid, offline_access
# Any scope beyond openid that returns PII = worth testing

# Find OAuth authorization URL in app JS/flows
grep -r "response_type=\|client_id=\|redirect_uri=\|scope=" <js-bundle> | head -20
```

## Phase 2: ID token PII claim analysis

```bash
# Your own authorization flow: request all supported scopes
# Construct authorization URL with all scopes
AUTH_URL="https://target.example.com/oauth/authorize?\
response_type=code\
&client_id=<app-client-id>\
&redirect_uri=<app-redirect-uri>\
&scope=openid+email+phone+address+profile\
&state=teststate123"

# After completing the flow, extract the ID token from the token response
curl -s -X POST "https://target.example.com/oauth/token" \
  -d "grant_type=authorization_code&code=<auth-code>&redirect_uri=<redirect>&client_id=<id>&client_secret=<secret>"

# Decode the ID token (JWT — no key needed to decode, only to verify)
ID_TOKEN="eyJ..."
# Decode header + payload (not signature)
echo $ID_TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | jq .

# Check which PII claims are present in the ID token:
# email, email_verified, phone_number, phone_number_verified,
# address { street_address, locality, region, postal_code, country },
# birthdate, gender, locale, name, given_name, family_name, picture
# national_id, ssn, tax_id (non-standard, platform-specific)
```

## Phase 3: UserInfo endpoint over-exposure

```bash
# Fetch the UserInfo endpoint with your access token
ACCESS_TOKEN="<your-access-token>"
USERINFO_URL=$(curl -s "https://target.example.com/.well-known/openid-configuration" | jq -r '.userinfo_endpoint')

curl -s "$USERINFO_URL" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq .

# Compare what UserInfo returns vs. what the UI shows the user
# Common over-exposures:
# - Full phone number when UI masks it
# - Full email when user expects it private
# - date_of_birth, national_id, address fields not visible in app UI
# - Custom claims: internal_user_id, admin_role, kyc_status, verification_level

# Test UserInfo with minimal scope token (openid only) — does it still return PII?
# If yes: scope-enforcement failure on UserInfo endpoint

# Test UserInfo without token (unauthenticated)
curl -s "$USERINFO_URL" | jq .
# Any data returned = critical unauthenticated PII exposure
```

## Phase 4: Implicit flow token leakage

```bash
# If response_type=token or response_type=id_token is supported (implicit flow):
# Tokens appear in the URL fragment → visible in Referer header, browser history, logs

# Check if implicit flow is supported
curl -s "https://target.example.com/.well-known/openid-configuration" | jq '.response_types_supported'
# ["code", "token", "id_token", "code token", ...] → implicit flow enabled

# Construct an implicit flow request (your own test account only)
AUTH_URL="https://target.example.com/oauth/authorize?\
response_type=token+id_token\
&client_id=<app-client-id>\
&redirect_uri=<app-redirect-uri>\
&scope=openid+email+phone\
&nonce=testnonc123"

# After redirect, the URL fragment contains: #access_token=...&id_token=...
# Any subsequent navigation from the app sends this in Referer header
# → token leakage to third-party analytics, CDNs, logging services

# Check if the app makes third-party requests after OAuth callback
# Inspect Referer headers sent to analytics.google.com, cdn.segment.io, etc.
# If Referer contains #access_token= → implicit flow token leak to third party
```

## Phase 5: redirect_uri manipulation

```bash
# Test if redirect_uri validation is bypassable

BASE_URI="https://app.target.example.com/oauth/callback"

# Test variations
VARIANTS=(
  "https://app.target.example.com.evil.com/oauth/callback"     # subdomain confusion
  "https://app.target.example.com/oauth/callback/../evil"      # path traversal
  "https://app.target.example.com/oauth/callback?next=https://evil.com"  # open redirect chain
  "https://evil.com"                                             # completely different domain
  "${BASE_URI}%40evil.com"                                      # URL-encoded @
  "${BASE_URI}%23evil.com/callback"                             # fragment injection
)

for uri in "${VARIANTS[@]}"; do
  encoded_uri=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$uri', safe='')")
  status=$(curl -sI "https://target.example.com/oauth/authorize?\
response_type=code&client_id=<id>&redirect_uri=${encoded_uri}&scope=openid&state=test" \
    | grep "^HTTP\|^Location")
  echo "URI: $uri → $status"
done

# If redirect goes to evil.com → authorization code sent to attacker (Critical)
# Record: the authorization URL with manipulated redirect_uri, the redirect response
```

## Phase 6: Missing PKCE (code interception)

```bash
# PKCE prevents authorization code interception
# Without PKCE, an attacker who intercepts the code can exchange it for tokens

# Check if PKCE is required
curl -s "https://target.example.com/oauth/authorize?\
response_type=code\
&client_id=<id>\
&redirect_uri=<uri>\
&scope=openid\
&state=test" -I | grep "Location"
# If authorization proceeds WITHOUT code_challenge → PKCE not enforced

# Check PKCE support in OIDC config
curl -s "https://target.example.com/.well-known/openid-configuration" | \
  jq '.code_challenge_methods_supported, .require_pkce'

# Test token exchange without code_verifier (should fail if PKCE required)
curl -s -X POST "https://target.example.com/oauth/token" \
  -d "grant_type=authorization_code&code=<intercepted-code>&redirect_uri=<uri>&client_id=<id>" | jq .
# Successful token issuance without code_verifier → PKCE not enforced (High)
```

## Phase 7: Account linking without verification

```bash
# Attack: link attacker's account to victim's identity via OAuth
# 1. Attacker initiates OAuth with victim's email (if email is known)
# 2. App links the OAuth identity to any existing account with matching email
# 3. Attacker gains access to victim's account

# Test: does "Sign in with Google" link to existing account by email without verification?
# 1. Create account B with email: victim@test.com (your test account)
# 2. Add OAuth social login for a Google account with email: victim@test.com
# 3. Check if the app now grants Google login access to account B's data
# → If yes: account takeover via email-based account linking (Critical)

# Also check: missing state parameter (CSRF on OAuth flow)
# Without state parameter, an attacker can force a victim to link their own session
# to an attacker-controlled OAuth account
curl -s "https://target.example.com/oauth/authorize?\
response_type=code&client_id=<id>&redirect_uri=<uri>&scope=openid"
# If state parameter is absent or optional → CSRF on OAuth (High)
```

## Phase 8: Scope over-permissioning and offline access

```bash
# Test requesting scopes beyond what the app needs
curl -s "https://target.example.com/oauth/authorize?\
response_type=code\
&client_id=<id>\
&redirect_uri=<uri>\
&scope=openid+email+phone+address+profile+offline_access+admin+read:all+write:all\
&state=test" -I | grep "Location"

# If the authorization server grants all requested scopes without user confirmation → scope over-permissioning

# Offline access: does the app issue refresh tokens that persist indefinitely?
curl -s -X POST "https://target.example.com/oauth/token" \
  -d "grant_type=refresh_token&refresh_token=<your-refresh>&client_id=<id>" | jq .
# Check: expires_in on refresh token? No expiry = long-lived access token risk
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| curl + jq | OAuth flow testing, token decoding | Always available |
| jwt_tool | JWT (ID token) claim analysis and manipulation | `pip install jwt_tool` |
| interactsh-client | Collaborator server for redirect_uri capture | `interactsh-client -server oast.pro` |
| nuclei | OAuth misconfiguration templates | `nuclei -t vulnerabilities/` |

## Completion self-check

- [ ] OIDC discovery document was fetched; all supported scopes and claims were noted.
- [ ] ID token claims were decoded and compared against what the UI displays.
- [ ] UserInfo endpoint was tested for PII over-exposure and unauthenticated access.
- [ ] Implicit flow was tested if response_type=token is supported.
- [ ] redirect_uri manipulation was tested with subdomain confusion and path traversal variants.
- [ ] Token exchange without code_verifier was tested to verify PKCE enforcement.
- [ ] Account linking was tested with two accounts sharing the same email.
- [ ] State parameter presence and binding to session was verified.
- [ ] All testing used your own test accounts; no real user tokens or codes were intercepted.
