---
name: osint-recon
description: "Invoke this skill when the task requires passive open-source intelligence gathering on an authorized target before active testing: discovering exposed sensitive data via search engines, code repositories, paste sites, breach databases, certificate transparency, cloud storage indexes, and social media to map the attack surface and find already-leaked credentials or PII. Bug bounty and authorized engagement use only."
---

# OSINT Reconnaissance (passive sensitive data discovery)

Under an **authorized** engagement, gather intelligence from public sources to find already-exposed sensitive data and expand the attack surface map — before any active testing touches the target. No requests are sent to the target's own infrastructure during this phase. Everything here is passive or queries third-party indexes. The standing finding quality gates apply: an OSINT discovery is a finding when it represents real attacker value that the target's security team needs to remediate.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Querying public indexes (Google, Shodan, GitHub, crt.sh) about the target | Accessing private repositories, internal systems, or authenticated resources not covered by the program |
| Reading publicly accessible leaked data to prove the exposure exists | Downloading, storing, or distributing real user PII or credentials beyond what is needed as evidence |
| Reporting found credentials with partial masking as proof | Using found credentials to authenticate to any system |
| Checking breach databases for domain exposure (HaveIBeenPwned API, DeHashed preview) | Purchasing or accessing full breach dumps |

## Phase 1: certificate transparency and subdomain discovery

```bash
# crt.sh — passive subdomain discovery via cert logs
curl -s "https://crt.sh/?q=%.target.example.com&output=json" \
  | jq -r '.[].name_value' | sort -u > crt_subdomains.txt

# cert.sh via subfinder (passive mode)
subfinder -d target.example.com -passive -silent -o subfinder_passive.txt

# Merge and deduplicate
sort -u crt_subdomains.txt subfinder_passive.txt > all_passive_subdomains.txt
wc -l all_passive_subdomains.txt
```

Internal or staging subdomains discovered via certs (e.g., `internal.target.example.com`, `staging-api.target.example.com`, `jenkins.target.example.com`) indicate infrastructure not meant for public exposure.

## Phase 2: search engine dorking

Run these queries manually in a browser. Do not automate Google searches.

```
# Exposed sensitive files
site:target.example.com ext:env OR ext:sql OR ext:log OR ext:bak OR ext:cfg OR ext:conf
site:target.example.com ext:json inurl:config OR inurl:settings OR inurl:credentials
site:target.example.com "DB_PASSWORD" OR "API_KEY" OR "SECRET_KEY" OR "PRIVATE_KEY"

# Admin / internal panels
site:target.example.com inurl:admin OR inurl:dashboard OR inurl:internal OR inurl:staff
site:target.example.com inurl:staging OR inurl:dev OR inurl:test OR inurl:uat

# Error pages with internal detail
site:target.example.com "stack trace" OR "internal server error" OR "exception" OR "debug"

# Directory listings
site:target.example.com "Index of /"

# Documents with PII
site:target.example.com ext:xlsx OR ext:csv OR ext:pdf filetype:xlsx OR filetype:csv

# Shodan (use Shodan web UI)
# org:"Target Company Name" port:22 OR port:3306 OR port:6379 OR port:9200
# hostname:target.example.com
# ssl.cert.subject.cn:target.example.com

# Censys (use Censys web UI)
# parsed.names: target.example.com
```

## Phase 3: GitHub and code repository scanning

```bash
# Search GitHub web UI (no automation — GitHub ToS):
# org:target-org "api_key" OR "api_secret" OR "password" OR "secret_key"
# org:target-org "DB_PASSWORD" OR "DATABASE_URL" OR "REDIS_URL"
# target.example.com "token" OR "key" OR "secret"
# "target.example.com" extension:env OR extension:json OR extension:yml

# trufflehog on public repos (authorized — public repos are public)
trufflehog github --org=target-org --only-verified=false --json > github_secrets.json

# Search gists
# GitHub web: gist.github.com search: target.example.com
```

Also check:
- [ ] Public CI/CD logs (GitHub Actions, CircleCI, Travis CI) — search for the org name and check build logs for accidental secret prints.
- [ ] Public Docker Hub images: `docker pull target-org/app:latest && docker history target-org/app:latest` — ENV layers may contain secrets.
- [ ] Public npm packages by the target org: `npm search target-org` — check package source for hardcoded values.
- [ ] Public PyPI packages: same approach.

## Phase 4: paste and leak site monitoring

```bash
# pwndb / dehashed — domain breach check (API, rate limited)
# Check via web UI: dehashed.com search for @target.example.com emails
# HaveIBeenPwned domain search (requires domain verification — skip if not available)
# Record: how many accounts exposed, breach names, data types (passwords, hashes, emails)

# grep.app — multi-repo code search
# https://grep.app/search?q=target.example.com&filter[repo][0]=public
# https://grep.app/search?q=%22target.example.com%22+password

# publicwww.com — search HTML/JS source
# https://publicwww.com/websites/%22target.example.com%22/
```

For breach exposures: record the number of accounts, data types, and breach source. Do not download or store full breach data.

## Phase 5: cloud storage and exposed assets

```bash
# S3 public bucket indexes (passive — no credentials)
# Try common bucket names via browser:
# https://target-backup.s3.amazonaws.com/
# https://target-data.s3.amazonaws.com/
# https://target-uploads.s3.amazonaws.com/

# Google Cloud Storage
# https://storage.googleapis.com/target-prod/
# https://storage.googleapis.com/target-backup/

# GrayhatWarfare — public S3/GCS/Azure bucket search
# https://buckets.grayhatwarfare.com/ — search for "target"
# Lists publicly accessible buckets and their contents
```

For any accessible bucket: list the first page of objects only. Record the bucket name, object count, and content types as evidence. Do not download bulk data.

## Phase 6: Shodan and internet-wide scanning data

Use Shodan web UI (no API automation needed for a single target):

```
# Search queries for Shodan
org:"Target Legal Name"
ssl:"target.example.com"
hostname:target.example.com
http.title:"Target App Name"
```

Look for:
- [ ] Exposed admin panels (Kibana, Grafana, Jenkins, Jupyter) with no authentication.
- [ ] Database ports directly accessible (3306, 5432, 27017, 6379, 9200).
- [ ] Development/staging servers with real data.
- [ ] VPN or remote access panels (Pulse Secure, Citrix, Fortinet) — version fingerprinting for CVE lookup.
- [ ] IoT or infrastructure devices on the same ASN.

For each exposed service: record the IP, port, service banner, and what data is accessible. Do not interact with the service beyond the banner grab Shodan already captured.

## Phase 7: social media and job posting intelligence

Review public sources for internal technology stack disclosure:

- [ ] **LinkedIn job postings**: technology mentions reveal stack (e.g., "Experience with AWS Aurora, Redis, Elasticsearch required" → confirms those services are in use).
- [ ] **GitHub developer profiles**: target's developers' public repos may contain personal projects with real target API keys or internal code snippets.
- [ ] **Stack Overflow / dev.to**: developers sometimes post code snippets with real connection strings or tokens.
- [ ] **Twitter/X**: developers sometimes tweet error messages or screenshots that expose internal paths or infrastructure details.

This phase is intelligence-gathering only. Record findings as facts (`record_fact`) rather than findings unless the exposed data is directly sensitive (a real credential in a Stack Overflow post, for example).

## Tools

| Tool | Use | Notes |
|---|---|---|
| subfinder (passive) | Subdomain enumeration without active DNS | Available in image |
| trufflehog | GitHub org secret scanning | Available in image |
| curl + jq | crt.sh certificate transparency queries | Always available |
| httpx | Probe discovered subdomains and assets | Available in image |
| Shodan / Censys / GrayhatWarfare | Internet-wide scan data lookup | Web UI only; no automation |
| nuclei | Exposed panel detection on discovered IPs | `nuclei -t exposed-panels/` |

## Completion self-check

- [ ] Certificate transparency logs were queried and all discovered subdomains were added to the asset graph.
- [ ] All six Google dork categories were run manually.
- [ ] GitHub org was searched for secrets via trufflehog and web search.
- [ ] Paste/breach sites were checked for the target domain.
- [ ] Common S3/GCS/Azure bucket names were probed passively.
- [ ] Shodan was queried for the target org and domain.
- [ ] All discovered sensitive data was recorded as a finding with the source URL and partial evidence; full sensitive values are in the evidence attachment only.
- [ ] No discovered credential was used for authentication.
