---
name: info-disclosure
description: "Invoke this skill when the task is finding information disclosure vulnerabilities on an authorized target: sensitive data exposed in HTTP response headers, error pages, debug endpoints, API responses, source code comments, robots.txt, sitemap, backup files, and directory listings. Covers low-effort, high-yield passive and semi-passive discovery before active exploitation skills are invoked. Bug bounty and authorized engagement use only."
---

# Information Disclosure

Under an **authorized** engagement, systematically collect sensitive information the target exposes passively or semi-passively — without authentication, without exploitation, and without triggering defensive systems. The standing finding quality gates apply: a disclosed value is only a finding if it provides real attacker value (server version alone is usually low; internal IP + service layout is medium; credentials or PII is high/critical).

## Boundaries

| Allowed | Prohibited |
|---|---|
| Reading any URL-accessible file or endpoint that returns a response without authentication | Accessing endpoints that require authentication beyond your own test account |
| Recording and reporting exposed sensitive values | Using exposed credentials or tokens to authenticate anywhere |
| Reading error page content and stack traces | Deliberately crashing production systems to trigger error pages at scale |
| Accessing robots.txt, sitemap.xml, backup files served by the web server | Accessing files that require bypassing authentication or authorization |

## Phase 1: HTTP response header audit

Collect headers from the main domain and all discovered subdomains (httpx output from bbot-recon):

```bash
# Bulk header collection
httpx -l subdomains.txt -include-response-headers -json -o headers.json

# Single target
curl -sI https://target.example.com/
```

Check for:

- [ ] **Server / X-Powered-By**: `Apache/2.4.49`, `PHP/7.4.3`, `ASP.NET`, `Express` — version fingerprinting enables CVE lookup.
- [ ] **X-AspNet-Version / X-AspNetMvc-Version**: exact framework version.
- [ ] **X-Generator / X-Drupal-Cache / X-Joomla-***: CMS fingerprint.
- [ ] **Internal IP in headers**: `X-Forwarded-For` echoed back, `X-Real-IP` exposing backend IP, `Via` header with internal proxy address.
- [ ] **Stack trace in response body**: 500 error responses containing file paths, class names, SQL queries, or environment variables.
- [ ] **Missing security headers** (defense-in-depth, low severity unless combined with another finding): `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Permissions-Policy`.
- [ ] **CORS misconfiguration** (covered fully in cors skill): `Access-Control-Allow-Origin: *` on authenticated endpoints.

## Phase 2: well-known and administrative paths

```bash
# Probe in bulk with httpx
cat << 'EOF' > probe_paths.txt
/robots.txt
/sitemap.xml
/.well-known/security.txt
/.well-known/openid-configuration
/crossdomain.xml
/clientaccesspolicy.xml
/phpinfo.php
/info.php
/test.php
/server-status
/server-info
/.htaccess
/.htpasswd
/web.config
/elmah.axd
/trace.axd
/api-docs
/swagger.json
/swagger.yaml
/openapi.json
/v1/api-docs
/v2/api-docs
/actuator
/actuator/env
/actuator/configprops
/actuator/mappings
/actuator/health
/actuator/info
/actuator/logfile
/actuator/heapdump
/metrics
/health
/debug
/console
/admin/console
/jmx
/_debug
/_ah/admin
EOF
httpx -l probe_paths.txt -mc 200,301,302,403 -silent -json -o probe_results.json
```

For each 200 response:
- [ ] `/robots.txt`: disallowed paths often reveal admin panels, API versions, or staging paths.
- [ ] `/swagger.json` / `/openapi.json`: full API specification — hand off to api-recon/api-security.
- [ ] `/actuator/env`: Spring Boot — may expose all environment variables including DB passwords, API keys.
- [ ] `/actuator/heapdump`: JVM heap dump — may contain in-memory secrets and session tokens.
- [ ] `/phpinfo.php`: PHP configuration, `$_SERVER` variables, loaded extensions, file paths.
- [ ] `/server-status`: Apache — active connections, internal IP addresses, request URIs.
- [ ] `/.well-known/openid-configuration`: OIDC metadata — reveals token endpoint, JWKS URI.

## Phase 3: error page and stack trace harvesting

Trigger error conditions deliberately on your own test session:

```bash
# Malformed JSON body
curl -X POST https://target.example.com/api/endpoint \
  -H 'Content-Type: application/json' -d '{"broken'

# Wrong Content-Type
curl -X POST https://target.example.com/api/endpoint \
  -H 'Content-Type: text/xml' -d '<test/>'

# Oversized parameter
python3 -c "print('A'*10000)" | xargs -I{} curl "https://target.example.com/search?q={}"

# Invalid type for numeric parameter
curl "https://target.example.com/api/user?id=INVALID"

# Path that likely does not exist
curl "https://target.example.com/this-path-does-not-exist-$(date +%s)"
```

Record full response bodies. Look for:
- File system paths (`/var/www/`, `C:\inetpub\`)
- Class names and stack frames (`at com.example.app.UserService.getUser`)
- SQL query fragments
- Internal hostnames or IP addresses
- Environment variable names or values
- Framework version strings

## Phase 4: source code comments and embedded metadata

```bash
# Download JS bundles (from api-recon harvest or manual)
# Search for inline comments with sensitive content
grep -rn "TODO\|FIXME\|password\|secret\|key\|token\|internal\|admin\|debug\|test" \
  --include="*.js" ./bundle_dir/ | grep -v "node_modules"

# Check HTML source for comments
curl -s https://target.example.com/ | grep -oP '<!--.*?-->' | head -50

# Check for embedded credentials in HTML meta or data attributes
curl -s https://target.example.com/ | grep -iE 'data-api|data-token|data-key|data-secret'
```

Also check:
- [ ] HTML `<meta>` tags: `<meta name="generator">` reveals CMS version.
- [ ] Inline `<script>` blocks: hardcoded configuration objects, API base URLs, feature flags.
- [ ] HTML comments containing version numbers, developer notes, internal paths, or disabled code blocks.
- [ ] `<input type="hidden">` fields exposing user IDs, internal tokens, or state parameters.

## Phase 5: backup and temporary file discovery

```bash
# Common backup extensions for known files
# If you know the app has index.php, check:
for ext in .bak .backup .old .orig .copy .tmp .swp .save .1 ~; do
  curl -sI "https://target.example.com/index.php${ext}" | grep -E "^HTTP|Content-Type"
done

# Fuzzing for backup files
ffuf -u https://target.example.com/FUZZ \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt \
  -mc 200 -fs 0 -o backup_fuzz.json
```

High-value backup targets:
- `config.php.bak`, `wp-config.php.bak`, `.env.bak`, `database.yml.bak`
- `app.js.backup`, `settings.py.old`
- Vim swap files: `.index.php.swp`, `.config.php.swp`
- Git conflict markers: files containing `<<<<<<< HEAD`

## Phase 6: directory listing and exposed file indexes

```bash
# Check for open directory listings
httpx -u https://target.example.com/ -path /uploads/ -mc 200 -silent
# Look for "Index of /" in response
curl -s https://target.example.com/uploads/ | grep -i "Index of"
```

If directory listing is enabled:
- [ ] `/uploads/`: user-uploaded files — may contain user documents, photos, PII.
- [ ] `/backups/`: database dumps, config archives.
- [ ] `/logs/`: application logs with usernames, emails, session tokens.
- [ ] `/exports/`: data export files.

For each accessible file, read the first 100 bytes to classify content before downloading:
```bash
curl -r 0-100 https://target.example.com/backups/db_export.sql
```

## Phase 7: Google dorks and passive external sources

```bash
# Target-specific dorks (run in browser — do not automate against Google)
site:target.example.com ext:env OR ext:sql OR ext:log OR ext:bak
site:target.example.com "DB_PASSWORD" OR "API_KEY" OR "SECRET_KEY"
site:target.example.com inurl:admin OR inurl:debug OR inurl:test
site:target.example.com "Index of /"

# GitHub — search for accidental commits
# Use GitHub web search: org:target-org "api_key" OR "password" OR "secret"
```

Also check:
- [ ] `gist.github.com`: developers sometimes paste config snippets with real credentials.
- [ ] Pastebin / paste.ee: leaked data mentioning the target domain.
- [ ] `publicwww.com`: source code search for the target domain in JS/HTML.
- [ ] `grep.app`: multi-repo code search for the target domain.

## Tools

| Tool | Use | Notes |
|---|---|---|
| httpx | Bulk header collection, path probing | Available in image |
| ffuf | Backup file and directory brute force | Available in image; use SecLists |
| curl / grep | Header inspection, error triggering, comment extraction | Always available |
| nuclei | Automated info-disclosure templates | `nuclei -t exposures/ -u https://target.example.com` |
| gau / waybackurls | Historical URL collection (passive) | Verify image availability |

## Completion self-check

- [ ] HTTP headers were collected from all in-scope subdomains, not just the main domain.
- [ ] Every well-known path from Phase 2 was probed.
- [ ] Error conditions were triggered with at least 4 different malformed inputs.
- [ ] JS bundle comments and HTML source were checked for hardcoded values.
- [ ] Backup file extensions were checked for all known application entry files.
- [ ] Directory listing was checked on all upload/media/export paths.
- [ ] Every finding includes the full response excerpt as evidence.
