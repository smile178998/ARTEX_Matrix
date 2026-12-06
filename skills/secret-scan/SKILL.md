---
name: secret-scan
description: "Invoke this skill when the task is finding exposed secrets, credentials, or sensitive data in an authorized target's public attack surface: hardcoded API keys and tokens in JS bundles or source repositories, exposed configuration files (.env, config.json, backup files), cloud storage misconfigurations, and secrets leaked through Git history or error responses. Bug bounty and authorized engagement use only."
---

# Secret Scan (exposed credentials and sensitive data discovery)

Under an **authorized** engagement, discover secrets and credentials that an attacker could harvest from the target's public attack surface without authentication. The standing finding quality gates and the adversarial gate in your system prompt apply throughout. A secret is only a finding once you have confirmed it is live and in-scope; an expired or revoked token is a hardening note, not a finding.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Detecting and sampling exposed secrets to prove existence | Using a discovered secret to access systems outside the engagement scope |
| Testing one secret to confirm it is live (single validation call, no side effects) | Authenticating with a live secret to enumerate, exfiltrate, or modify data beyond proving validity |
| Reporting the secret's location, type, and confirmation status | Storing or sharing real credentials outside the engagement's secure evidence store |
| Scanning public-facing assets in scope: web roots, JS bundles, public repos, open storage | Accessing private repos, internal systems, or third-party services using found credentials |
| Git history scanning of repos the program explicitly includes | Accessing repos not in the program's written scope, even if discoverable |

A live credential proof uses the minimum confirming call: a read-only validity check (e.g., `GET /api/user` with the found token) that returns the authenticated identity or a 200/non-401. Never use a confirmed secret to escalate further — stop at proof of validity and report.

## Phase 1: JS bundle and static asset harvest

Handoff from api-recon (use the `harvest_static.py` and `runtime_harvest.js` scripts from that skill to collect JS bundles and static files first).

- [ ] Download all `.js`, `.map`, `.json` files from the target's web roots and CDN paths.
- [ ] Run `trufflehog filesystem --only-verified=false --json` over the downloaded bundle directory.
- [ ] Run `gitleaks detect --source <bundle_dir> --no-git` as a second pass with different regex patterns.
- [ ] Grep manually for high-signal patterns:
  - `(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["'][^"']{8,}["']`
  - `(token|access[_-]?token|bearer)\s*[:=]\s*["'][^"']{8,}["']`
  - `(secret|password|passwd|pwd)\s*[:=]\s*["'][^"']{6,}["']`
  - `(sk|pk|rk)[-_][a-zA-Z0-9]{20,}` (Stripe, Twilio, SendGrid patterns)
  - AWS: `AKIA[0-9A-Z]{16}` and 40-char base62 secret
  - GCP: `AIza[0-9A-Za-z\\-_]{35}`
  - GitHub: `gh[pousr]_[A-Za-z0-9]{36,}`
  - Private key PEM headers: `-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----`
- [ ] Check source maps (`.js.map`): they often contain the original pre-minified source with comments and config blocks.
- [ ] Check `window.__INITIAL_STATE__`, `window.__CONFIG__`, `window.env`, and inline `<script>` JSON blobs in the HTML.

## Phase 2: exposed configuration and backup files

Use `ffuf` with a configuration-file wordlist (e.g., SecLists `Fuzzing/LFI/LFI-gracefulsecurity-linux.txt` and `Discovery/Web-Content/raft-medium-files.txt` filtered to config extensions):

- [ ] `.env`, `.env.local`, `.env.production`, `.env.backup`
- [ ] `config.json`, `config.yml`, `settings.json`, `appsettings.json`, `appsettings.Production.json`
- [ ] `database.yml`, `secrets.yml`, `credentials.yml` (Rails/Django patterns)
- [ ] `wp-config.php.bak`, `web.config.bak`, `*.config.old`
- [ ] `app.config`, `app.yml`, `local_settings.py`
- [ ] `docker-compose.yml`, `docker-compose.override.yml`, `.docker/config.json`
- [ ] `Dockerfile` exposed under web root
- [ ] `package.json`, `composer.json` (dependency lists can reveal internal packages or private registry URLs)

For each 200 response, record the full body as evidence and grep for credential patterns before reporting. A config file containing only non-sensitive data is not a finding.

## Phase 3: Git and VCS exposure

- [ ] Check `/.git/HEAD` — a 200 response means the `.git` directory is exposed.
- [ ] If `.git/` is exposed, use `git-dumper` or `gitdumper.sh` to reconstruct the repository in the work dir.
- [ ] Run `trufflehog git file://./recovered_repo --only-verified=false` over the full history.
- [ ] Run `git log --all --oneline` and inspect commits with keywords: `password`, `secret`, `key`, `token`, `credential`, `private`, `prod`.
- [ ] Check `.gitignore` for hints about files that were once tracked and removed: removed files may still be in history.
- [ ] Check for other VCS indicators: `/.svn/entries`, `/.hg/store/00manifest.i`, `/.bzr/README`.

## Phase 4: error response and debug endpoint leakage

- [ ] Trigger 500 errors deliberately (malformed JSON, wrong Content-Type, truncated body) and inspect the response for stack traces, internal paths, framework versions, DSN strings, or env vars.
- [ ] Check known debug paths: `/debug`, `/metrics`, `/actuator`, `/actuator/env`, `/actuator/configprops`, `/actuator/mappings`, `/health`, `/info`, `/_debug`, `/phpinfo.php`, `/server-status`, `/server-info`.
- [ ] Spring Boot Actuator `/actuator/env` can expose all environment variables including secrets — confirm existence with a HEAD request before fetching the full body.
- [ ] Laravel `APP_DEBUG=true` pages expose full `.env` contents in the error HTML.
- [ ] Django `DEBUG=True` pages expose `settings.py` contents.
- [ ] Record the full response body as evidence; redact actual secret values in the report summary but keep the full value in the evidence attachment for the security team.

## Phase 5: credential validity confirmation

For each candidate secret found in Phases 1–4:

1. Classify the secret type (AWS key, GitHub token, Stripe key, generic JWT signing key, database DSN, etc.).
2. Make **one** minimum read-only validation call appropriate to the type:
   - AWS: `aws sts get-caller-identity` (reveals account id and role, no side effects)
   - GitHub: `GET /user` with `Authorization: token <found>` (reveals login)
   - Stripe: `GET /v1/balance` (reveals live/test mode and account)
   - Generic bearer: `GET /api/me` or the target's own identity endpoint
3. Record the HTTP request and response as evidence (mask the credential value in the finding body, keep it in the evidence attachment).
4. **Stop here.** Do not use the confirmed identity to access, enumerate, or modify any resource.
5. Report as: secret type, location (file, URL, line), confirmation method, confirmed identity/scope returned, severity.

## Phase 6: third-party and dependency exposure

- [ ] Check `package.json`/`composer.json`/`go.mod` for private registry URLs or internal package names that reveal internal infrastructure.
- [ ] Inspect npm `package-lock.json` or `yarn.lock` for resolved URLs pointing to internal registries.
- [ ] Check for dependency confusion candidates: internal package names that do not exist on the public registry.
- [ ] Check error messages from dependency fetchers for internal proxy/registry addresses.

## Tools

| Tool | Use | Notes |
|---|---|---|
| trufflehog | Multi-source secret scanning with entropy + regex | `pip install trufflehog3` or binary release; prefer `--only-verified=false` to catch all candidates |
| gitleaks | Git history and filesystem secret scanning | `gitleaks detect --source <dir> --no-git` for non-git dirs |
| git-dumper | Reconstruct exposed `.git` directories | Verify container availability; use only against in-scope `.git` exposures |
| ffuf | Config file brute force | Available in image; use SecLists wordlists |
| trufflehog / grep | JS bundle pattern matching | Manual grep patterns listed above as fallback |
| curl + jq | Credential validity confirmation | Single read-only call per secret |
| aws CLI | AWS key validation | `aws sts get-caller-identity` only |

## Completion self-check

- [ ] Every JS bundle and static file from the target was scanned, not just the index page.
- [ ] Every candidate secret has an explicit disposition: live (confirmed with a single validation call), expired/revoked (confirmed by 401/403 from the validation endpoint), or unconfirmed (validation call not attempted — state why).
- [ ] No confirmed secret was used beyond the single validation call.
- [ ] Evidence attachments contain the original HTTP exchange; the finding body masks the credential value.
- [ ] Git history was scanned if `.git/` was exposed.
