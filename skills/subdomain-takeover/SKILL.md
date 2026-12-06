---
name: subdomain-takeover
description: "Invoke this skill when the task is finding subdomain takeover vulnerabilities on an authorized target: dangling DNS CNAME/A records pointing to unclaimed cloud services, expired third-party integrations, abandoned hosting, and NS delegation takeovers. Covers detection, claim proof, and impact demonstration (cookie theft, phishing surface, CSP bypass). Bug bounty and authorized engagement use only."
---

# Subdomain Takeover

Under an **authorized** engagement, find subdomains whose DNS records point to services or infrastructure that are no longer claimed, then prove the takeover is possible by registering the resource and demonstrating the impact. The standing finding quality gates apply. Proof requires actually claiming the resource — an unclaimed subdomain with a CNAME pointing to a deletable service is only a finding once you have demonstrated the claim is possible (by claiming it, then releasing it immediately).

## Boundaries

| Allowed | Prohibited |
|---|---|
| Registering an unclaimed cloud resource to prove takeover, then immediately releasing it | Keeping a claimed resource; using the takeover for anything beyond the PoC |
| Hosting a neutral proof page (`subdomain-takeover-proof-<uuid>.html`) on the claimed resource | Hosting any content that could mislead users, serve malware, or harvest credentials from real users |
| Demonstrating cookie scope to prove `Secure` / `HttpOnly` / domain-scoped cookie theft is theoretically possible | Actually capturing any real user's cookie or credential |
| Reporting a dangling CNAME without claiming it, if the program accepts unclaimed evidence | Claiming resources on services that require a paid subscription to register |

Always release the claimed resource within the same work session. Document the claim and release timestamps in the evidence.

## Phase 1: subdomain enumeration

Handoff from bbot-recon: use the full subdomain list it produced. If not available:

```bash
# Passive enumeration
subfinder -d target.example.com -silent -o subdomains.txt
amass enum -passive -d target.example.com -o subdomains_amass.txt
sort -u subdomains.txt subdomains_amass.txt > all_subdomains.txt

# Resolve all subdomains
dnsx -l all_subdomains.txt -json -o resolved.json
```

## Phase 2: dangling record detection

A dangling record is a DNS entry pointing to a service that no longer exists or is not claimed by the target.

```bash
# Check for CNAME chains that resolve to service-specific error pages
# subjack: fast automated dangling CNAME detection
subjack -w all_subdomains.txt -t 100 -timeout 30 -ssl -c /usr/share/subjack/fingerprints.json -o takeover_candidates.txt

# nuclei subdomain takeover templates
nuclei -l all_subdomains.txt -t takeovers/ -o nuclei_takeover.json

# Manual check for CNAME destination
dig CNAME sub.target.example.com +short
# If the CNAME destination returns NXDOMAIN → dangling
dig sub.target.example.com +short
```

### Common dangling CNAME patterns

| Service | Dangling indicator |
|---|---|
| AWS S3 | `NoSuchBucket` XML response |
| AWS Elastic Beanstalk | `NXDOMAIN` on `*.elasticbeanstalk.com` |
| GitHub Pages | `There isn't a GitHub Pages site here` |
| Heroku | `No such app` |
| Netlify | `Not found - Request ID` |
| Fastly | `Fastly error: unknown domain` |
| Shopify | `Sorry, this shop is currently unavailable` |
| Azure (various) | `404 Web Site not found` on `*.azurewebsites.net` |
| Zendesk | `Help Center Closed` |
| Surge.sh | `project not found` |
| Readme.io | `Project doesnt exist... yet!` |
| Cargo | `404 — Page not found` |
| Tumblr | `There's nothing here` with Tumblr branding |

## Phase 3: takeover claim and proof

For each confirmed dangling CNAME:

1. Identify the target service from the CNAME destination.
2. Register the resource on that service using the exact subdomain name the CNAME points to.
3. Host a neutral proof file: `subdomain-takeover-proof-<your-uuid>.txt` with content `Subdomain takeover PoC — authorized bug bounty test by [your handle] — [timestamp]`.
4. Verify the subdomain now serves your content:
   ```bash
   curl -v https://sub.target.example.com/subdomain-takeover-proof-<uuid>.txt
   ```
5. Take a screenshot and record the DNS lookup + HTTP response as evidence.
6. **Immediately release the resource** (delete the GitHub Pages repo, S3 bucket, Heroku app, etc.).
7. Record the release timestamp.

## Phase 4: impact demonstration

After claim proof (before releasing), document the impact tier:

### Cookie theft (highest impact)

If the main application sets cookies with `Domain=.target.example.com` (note the leading dot), any subdomain including the taken-over one can receive those cookies:

```bash
# Check cookie scope from the main app
curl -sI https://target.example.com/ | grep -i set-cookie
# Look for: Domain=.target.example.com (dot-prefixed = all subdomains)
```

If cookies are scoped to the parent domain, the takeover is critical — a real attacker hosting a phishing page on the subdomain receives the victim's session cookies automatically.

### Content Security Policy bypass

If the main app's CSP includes the taken-over subdomain as a trusted source:

```bash
curl -sI https://target.example.com/ | grep -i content-security-policy
# Look for: script-src 'self' sub.target.example.com
```

A script-src entry for the taken-over subdomain means an attacker can host malicious JS there and have it execute on the main application.

### Phishing surface

The subdomain inherits the target's brand trust (same parent domain, possibly HTTPS with a valid certificate from Let's Encrypt). Document this as a phishing amplifier in the finding, not by hosting phishing content.

### CORS trust

```bash
curl -sI https://app.target.example.com/ -H 'Origin: https://sub.target.example.com' | grep -i access-control
```

If `Access-Control-Allow-Origin: https://sub.target.example.com` is returned, the takeover allows cross-origin reads of the main application's authenticated responses.

## Phase 5: NS delegation takeover

If a subdomain has its own NS records delegated to a third-party DNS provider that is no longer configured:

```bash
dig NS sub.target.example.com
# If NS records exist but the nameservers return SERVFAIL or NXDOMAIN → NS takeover candidate
```

NS delegation takeovers allow full DNS control of the subdomain, which is critical (arbitrary A/CNAME records, MX takeover for email interception, TXT record manipulation for SPF/DKIM bypass). Report as critical without attempting to register the NS zone.

## Tools

| Tool | Use | Notes |
|---|---|---|
| subfinder | Passive subdomain enumeration | Available in image |
| dnsx | Bulk DNS resolution | Available in image |
| subjack | Dangling CNAME fingerprinting | Verify image availability |
| nuclei | Takeover template scanning | `nuclei -t takeovers/` |
| dig / host | Manual DNS record lookup | Always available |
| curl | Claim verification and cookie/CORS impact testing | Always available |

## Completion self-check

- [ ] Full subdomain list was obtained from bbot-recon or fresh enumeration before starting.
- [ ] Every CNAME was checked for dangling status (NXDOMAIN destination or service error page).
- [ ] Every claimed resource hosted only the neutral proof file and nothing else.
- [ ] Every claimed resource was released within the same work session; release timestamp is recorded.
- [ ] Cookie scope, CSP, and CORS were checked for each confirmed takeover to establish the impact tier.
- [ ] NS delegation takeovers were reported without attempting to register the zone.
