---
name: session-auth
description: "Invoke this skill when the task is testing authentication and session management vulnerabilities on an authorized target: session fixation, insecure cookie attributes, password reset flaws, account takeover via weak tokens or predictable identifiers, 2FA bypass, credential stuffing surface mapping, and authentication state confusion. Bug bounty and authorized engagement use only."
---

# Session and Authentication Testing

Under an **authorized** engagement, test authentication and session management for vulnerabilities that could allow an attacker to take over another user's account or access their data. The standing finding quality gates and the adversarial gate apply throughout. All testing uses accounts you created or that the program explicitly provided — never test flows that require another real user's interaction without that user's consent.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Testing login, logout, and password reset flows with accounts you registered | Testing flows that require a real victim user to click a link or take an action (unless you control both accounts) |
| Proving account takeover with two test accounts you control | Using a vulnerability to access, read, or modify any real user's account |
| Mapping credential stuffing surface (rate limits, lockout behavior, response differences) | Performing actual credential stuffing against real accounts |
| Verifying session token entropy by collecting samples from your own sessions | Collecting session tokens from other users' sessions |
| Testing 2FA bypass with your own enrolled second factor | Bypassing another real user's 2FA |
| Demonstrating session fixation by fixating your own session | Fixating a session that another real user will then authenticate into (requires a real victim, out of scope unless a trusted collaborator) |

An account takeover finding is proven with two accounts you control: attacker account and victim account. Never prove it by actually taking over a real user's account.

## Phase 1: authentication surface mapping

Before testing, map every authentication endpoint:

- [ ] Primary login: form POST, JSON body, Basic/Digest, SSO redirect.
- [ ] OAuth / OIDC endpoints: `/authorize`, `/token`, `/callback`, `/logout`.
- [ ] Password reset: request form, email link, token submission, confirmation.
- [ ] Email change and account merge flows.
- [ ] 2FA enrollment, verification, and recovery flows.
- [ ] "Remember me" / persistent session flows.
- [ ] API key and personal access token issuance and revocation.
- [ ] Session termination: logout, "log out all devices", token revocation.

Record each endpoint's URL, method, parameters, and response structure as the working artifact.

## Phase 2: session token analysis

Collect 20+ session tokens from repeated fresh logins with the same test account:

- [ ] **Entropy**: are tokens random and sufficiently long? Use `trufflehog`'s entropy scorer or manual check: a hex-encoded 128-bit random token is the minimum; shorter or non-random tokens are a finding.
- [ ] **Format**: JWT (decode and inspect claims — see api-security Phase 2 for JWT attacks), opaque token, session ID.
- [ ] **Predictability**: collect tokens across time and account; look for sequential counters, timestamps, username derivation, or truncated UUIDs.
- [ ] **Cookie attributes**:
  - `Secure` flag absent → token transmittable over HTTP.
  - `HttpOnly` flag absent → token readable via XSS (note as defense-in-depth; not standalone finding unless XSS exists).
  - `SameSite=None` without `Secure` → rejected by browsers, but flag for misconfiguration.
  - `SameSite` absent or `Lax` on a mutation endpoint → CSRF vector.
  - Domain scope too broad: `.example.com` covers all subdomains including attacker-controlled ones.
- [ ] **Token scope**: does the same token grant access to both the web app and the API? Cross-service token reuse amplifies impact.
- [ ] **Post-logout validity**: log out, then replay the old session cookie — if the server still accepts it, the token was not invalidated server-side.
- [ ] **Post-password-change validity**: change the password with one session; replay the old session — if still accepted, session invalidation on credential change is missing.

## Phase 3: password reset flow

- [ ] **Token entropy**: request 10+ reset links for the same account; compare tokens for predictability or sequential structure.
- [ ] **Token expiry**: request a token, wait past the stated expiry (or the program's minimum acceptable window), then use it.
- [ ] **Token reuse**: use a reset token to change the password; then try to use the same token again.
- [ ] **Host header injection**: in the reset request, modify `Host:` to a collaborator domain. If the reset email contains your collaborator URL, the server builds the reset link from the `Host` header — attacker can steal the token by modifying the header on the request (requires MITM or a form submission attacker controls).
- [ ] **Account oracle**: do the response bodies or timing differ between `email exists` and `email not found`? A difference is an enumeration finding.
- [ ] **Parameter pollution**: `email=victim@example.com&email=attacker@example.com` — does the reset email go to the attacker?
- [ ] **Token in URL vs body**: a token delivered in a URL path (`/reset?token=...`) is logged by proxies and may appear in `Referer` headers; prefer a POST body delivery — if the target uses URL delivery, note as a defense-in-depth issue, not a standalone finding.
- [ ] **No token at all**: some flows use a "magic link" or time-based OTP; test for token absence or static token.

## Phase 4: session fixation

- [ ] Obtain a pre-authentication session ID (from a `Set-Cookie` on the login page load, or any unauthenticated endpoint).
- [ ] Authenticate with that session ID: does the server issue a **new** session ID after successful login?
- [ ] If the pre-authentication session ID remains valid after login, session fixation is confirmed: an attacker who sets a victim's cookie to a known value (via subdomain cookie injection, XSS, or network MITM) will inherit the authenticated session.
- [ ] Confirm with two browser sessions: session A gets the pre-auth cookie; session B authenticates with that same cookie value forced in. If session A is now authenticated, the finding is proven.

## Phase 5: 2FA and MFA bypass

- [ ] **Code reuse**: submit a valid TOTP code twice within the same 30-second window — does the second submission succeed? (It should not.)
- [ ] **Response manipulation**: intercept the failed 2FA response (`{"success": false}`) and replay it modified to `{"success": true}` — does the server trust the client's self-reported success?
- [ ] **Step skipping**: after the first factor succeeds (redirected to 2FA page), directly request an authenticated resource URL — does the server enforce that 2FA was completed?
- [ ] **Backup code bruteforce**: are backup codes rate-limited? Test with 5–10 invalid codes and observe whether lockout or slowdown is applied.
- [ ] **Fallback method downgrade**: does "I lost my authenticator" fall back to email, and is that email link tested separately for the reset-flow weaknesses in Phase 3?
- [ ] **Rate limit on TOTP**: is there a lockout after N failed TOTP attempts? If not, a 6-digit TOTP is exhaustible (1,000,000 codes); note the absence of lockout and the attack feasibility at the target's expiry window.

## Phase 6: OAuth and SSO account takeover vectors

- [ ] **Account pre-hijacking**: register an account with `victim@example.com` before the victim does (if registration is open); when the victim later logs in via OAuth, does the platform merge or link the existing account?
- [ ] **Email-match account linking**: if the OAuth provider returns `email: victim@example.com`, does the platform automatically link to any existing local account with that email, without further verification?
- [ ] **State parameter CSRF**: initiate an OAuth flow, capture the authorization URL, then use a different browser session to follow it — if the platform completes login without validating `state`, CSRF on the OAuth callback is confirmed.
- [ ] **`redirect_uri` bypass**: append path traversal or parameter pollution to the registered `redirect_uri`: `https://app.example.com/callback%2F..%2F..%2Fattacker` or `https://app.example.com/callback?next=//attacker.com`. If the server accepts the modified URI, the authorization code can be redirected to attacker-controlled destination.
- [ ] **Nonce absence on OIDC `id_token`**: if the platform accepts `id_token` without verifying the `nonce` claim, replay of a captured token from one session into another may succeed.

## Phase 7: credential stuffing surface and account enumeration

Do **not** perform actual credential stuffing. Map the surface only:

- [ ] **Login response oracle**: do different error messages distinguish `username not found` from `password incorrect`? Record both message texts as evidence. A uniform "invalid credentials" response is correct behavior.
- [ ] **Timing oracle**: time 50 login attempts for a known-valid username vs. a known-invalid username; a consistent timing difference (> 50ms) is a username enumeration side-channel.
- [ ] **Rate limiting and lockout**: send 10 invalid login attempts for a test account you control. Record whether lockout, CAPTCHA, or throttling is applied, and at what threshold.
- [ ] **IP rotation bypass**: send the first 5 invalid attempts; then rotate `X-Forwarded-For` for the next 5 — does the counter reset? Report bypass mechanism, not the volume.
- [ ] **Registration oracle**: does the registration form immediately report `email already taken`? This is an intentional design trade-off; report as a low if the program treats enumeration as in-scope.

## Tools

| Tool | Use | Notes |
|---|---|---|
| curl + jq | Manual request replay for all phases | Always available |
| jwt_tool | JWT session token attacks | See api-security Phase 2 |
| interactsh-client | Host header injection callback for password reset Phase 3 | `interactsh-client -server oast.pro` |
| ffuf | Rate-limit and lockout threshold mapping (low volume) | `--rate` to stay within impact budget |
| Burp Suite (if available) | Session token entropy analysis, session comparison | `Sequencer` module for token randomness |
| python3 (statistics) | Token timing measurement across 50 samples | Available in image |

## Completion self-check

- [ ] Every authentication endpoint identified in Phase 1 was tested or explicitly deferred with a reason.
- [ ] Session token analysis used 20+ samples from your own test account — no other user's tokens.
- [ ] Password reset token entropy was measured across 10+ samples.
- [ ] Every 2FA bypass attempt used your own enrolled authenticator and test accounts.
- [ ] OAuth findings are proven with two accounts you control; no real user account was accessed.
- [ ] Rate-limit surface mapping used low volume (≤ 10 probes per threshold) against test accounts.
- [ ] Post-logout and post-password-change session validity checks were performed and their results recorded.
