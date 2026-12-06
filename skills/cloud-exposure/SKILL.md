---
name: cloud-exposure
description: "Invoke this skill when the task is finding cloud misconfiguration vulnerabilities on an authorized target: publicly readable or writable S3/GCS/Azure Blob storage, exposed cloud metadata endpoints (SSRF to 169.254.169.254), unauthenticated cloud function/Lambda invocations, over-permissive IAM via exposed keys, and exposed container registries or build artifacts. Bug bounty and authorized engagement use only."
---

# Cloud Exposure (cloud misconfiguration and sensitive data)

Under an **authorized** engagement, discover cloud misconfigurations that expose credentials, internal data, or customer PII. The standing finding quality gates and the adversarial gate apply throughout. Proof of a misconfiguration uses the minimum access necessary to confirm the boundary is broken — never enumerate, download, or exfiltrate real customer data beyond a single confirming sample.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Listing a bucket's object keys to prove public read access | Downloading bulk data or full files containing real user PII |
| Reading one metadata endpoint response to prove SSRF → credential exposure | Using retrieved cloud credentials to access any service or resource |
| Confirming a public bucket allows anonymous write by uploading a test file you created | Writing to production paths or overwriting existing objects |
| Listing unauthenticated cloud function endpoints | Invoking a function in a way that modifies state, sends external requests, or incurs costs |
| Confirming an over-permissive CORS policy returns credentials to a cross-origin request | Using returned credentials or tokens for any further access |

If a bucket listing reveals real PII (email addresses, SSNs, payment card data visible in filenames or the first line of a sample), **stop, do not download further, and report with the listing as evidence**. Proof of access does not require reading the data.

## Phase 1: S3 and cloud storage enumeration

### Bucket discovery

- [ ] Derive candidate bucket names from the target: `<brand>`, `<brand>-assets`, `<brand>-uploads`, `<brand>-backup`, `<brand>-prod`, `<brand>-dev`, `<brand>-static`, `<brand>-data`, `<brand>-logs`, `<brand>-media`.
- [ ] Check subdomain takeover candidates found by bbot-recon: `*.s3.amazonaws.com`, `*.storage.googleapis.com`, `*.blob.core.windows.net` CNAMEs that resolve but return 404/NoSuchBucket indicate the bucket name is free for registration (report as subdomain takeover, not cloud exposure).
- [ ] Use `cloud_enum` or manual HTTP probes to test bucket names across AWS, GCP, and Azure simultaneously.
- [ ] Check the target's HTML source, JS bundles, and API responses for direct storage URLs (`https://<bucket>.s3.amazonaws.com/`, `https://storage.googleapis.com/<bucket>/`).

### Access level confirmation

For each bucket found, confirm the access level with the **minimum confirming request**:

- [ ] **Anonymous list**: `aws s3 ls s3://<bucket> --no-sign-request` or `GET /?list-type=2` without credentials. A non-empty listing or a `ListBucketResult` XML response with keys confirms public read-list.
- [ ] **Anonymous read (single object)**: fetch one non-sensitive key (prefer files like `README.md`, `robots.txt`, or any `.txt` from the listing). Do not fetch files whose names suggest PII (`users.csv`, `customer_export.json`, `backup.sql`).
- [ ] **Anonymous write**: upload a file you created (`PUT /<your-test-uuid>.txt` with a neutral body). If 200: record the response and immediately `DELETE` the test object. Report write access as critical.
- [ ] **GCS**: `gsutil ls gs://<bucket>` with no credentials. `storage.googleapis.com/<bucket>?prefix=` for HTTP.
- [ ] **Azure Blob**: `GET https://<account>.blob.core.windows.net/<container>?restype=container&comp=list` without `Authorization`.

## Phase 2: cloud metadata SSRF

Trigger SSRF to the instance metadata service through URL-taking parameters discovered during api-recon (webhooks, avatar import URLs, link preview fetchers, PDF generators, HTML-to-image converters).

Target endpoints (attempt in order, stop at the first successful response):

```
AWS IMDSv1:   http://169.254.169.254/latest/meta-data/iam/security-credentials/
AWS IMDSv2:   PUT http://169.254.169.254/latest/api/token (TTL header required)
GCP:          http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
Azure:        http://169.254.169.254/metadata/instance?api-version=2021-02-01
              http://169.254.169.254/metadata/identity/oauth2/token?resource=...
```

- [ ] Confirm the SSRF channel first with a DNS callback (Burp Collaborator / interactsh): `http://<your-collab-id>.oastify.com`. Record the DNS ping as evidence of the outbound channel.
- [ ] Only after DNS callback confirms the channel, attempt the metadata URL.
- [ ] If a credential response is returned (AWS `AccessKeyId`/`SecretAccessKey`/`Token`, GCP `access_token`, Azure bearer): record it as evidence. **Do not use it.** Report with the full response body masked in the summary and kept in the evidence attachment.
- [ ] If IMDSv1 returns credentials and IMDSv2 also returns credentials, note that IMDSv1 is not disabled (defense-in-depth finding in addition to the SSRF).

## Phase 3: unauthenticated cloud function and API gateway endpoints

- [ ] Enumerate AWS Lambda function URLs (format: `https://<id>.lambda-url.<region>.on.aws/`), Google Cloud Run / Cloud Functions (`https://<region>-<project>.cloudfunctions.net/<name>`), Azure Functions (`https://<app>.azurewebsites.net/api/<func>`).
- [ ] Probe each discovered endpoint with a neutral GET and record the response code. A 200 from a function that should require auth is the finding.
- [ ] Do **not** send payloads that trigger state changes, outbound HTTP calls to third parties, or database writes.
- [ ] Check for function-level CORS misconfigurations: a cross-origin request returning `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true` and a cookie, JWT, or key in the response body is a critical finding.

## Phase 4: container registry and build artifact exposure

- [ ] Check `registry.<target>.com`, `docker.<target>.com`, `ghcr.io/<target>`, `<target>.azurecr.io`, `<region>.ocir.io/<tenancy>/<target>` for unauthenticated catalog access.
- [ ] AWS ECR public gallery: `GET https://public.ecr.aws/v2/<org>/<repo>/tags/list` without credentials.
- [ ] A publicly readable image can contain hardcoded secrets: pull a layer manifest (not the full image) and inspect the config JSON for `ENV` variables.
- [ ] Check CI artifact stores linked from public GitHub Actions runs: `actions/upload-artifact` outputs are publicly readable on public repositories; check the workflow YAML for uploads of `.env`, key files, or build outputs that contain secrets.
- [ ] Check for exposed Helm chart repositories (`index.yaml` listing) that reveal internal service names, namespaces, or image references.

## Phase 5: over-permissive CORS and credential forwarding

- [ ] For every authenticated endpoint, send a cross-origin preflight with `Origin: https://attacker.com` and `Access-Control-Request-Headers: Authorization`.
- [ ] If the server reflects the attacker origin in `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`, the finding exists regardless of whether the endpoint requires authentication (the trust boundary is broken).
- [ ] Record the full preflight + actual cross-origin request/response pair as evidence.
- [ ] A wildcard `Access-Control-Allow-Origin: *` without credentials is not a finding unless combined with a sensitive unauthenticated response.

## Phase 6: cloud-specific misconfiguration checklist

- [ ] **S3 Block Public Access** disabled at account or bucket level (check bucket ACL and policy via public read of `?acl` if the bucket is already public-read).
- [ ] **GCS uniform bucket-level access** disabled + legacy ACL grants `allUsers` read.
- [ ] **Azure SAS URL exposure**: SAS tokens embedded in JS bundles or API responses; check expiry time and permissions (`sp=` parameter: `r`=read, `w`=write, `d`=delete).
- [ ] **Elasticsearch / OpenSearch / Kibana** exposed without auth (`GET /` returns cluster name and version; `GET /_cat/indices` lists indices).
- [ ] **Firebase / Firestore** open rules: `GET https://<project>.firebaseio.com/.json` returns data if rules allow `auth == null`.
- [ ] **MongoDB Atlas** public data API or accidentally exposed cluster (port 27017 on reachable IPs from scope).

## Tools

| Tool | Use | Notes |
|---|---|---|
| aws CLI | S3 listing, STS validation | `--no-sign-request` for anonymous checks |
| cloud_enum | Multi-cloud bucket discovery | Verify image availability; fallback to manual HTTP |
| gsutil | GCS bucket enumeration | Available if gcloud SDK installed |
| curl | Azure Blob, metadata, CORS checks | Always available |
| interactsh-client | DNS/HTTP callback for SSRF confirmation | `interactsh-client -server oast.pro` |
| trufflehog | Scan pulled container layer configs for secrets | Use after manifest pull, not full image pull |
| ffuf | Cloud function endpoint brute force | Available in image |

## Completion self-check

- [ ] Every storage bucket finding was confirmed with a listing response or a single non-PII object read — no bulk download.
- [ ] Every SSRF-to-metadata finding has a DNS callback as the primary evidence channel; credential retrieval is secondary and the credential was not used.
- [ ] No test objects were left in production storage.
- [ ] No discovered cloud credential was used for any purpose beyond recording as evidence.
- [ ] CORS findings are confirmed with an actual cross-origin exchange, not just the preflight.
