---
name: mobile-recon
description: "Invoke this skill when the target has an Android or iOS mobile application and the task is finding hardcoded secrets, undocumented API endpoints, and sensitive data exposure in the app binary: APK decompilation with apktool/jadx, IPA analysis, hardcoded API keys/credentials/tokens, Firebase/cloud storage configuration, SSL pinning indicators, embedded PII, and hidden API endpoints not visible in web traffic. Bug bounty and authorized engagement use only."
---

# Mobile App Reverse Engineering for PII Discovery

Under an **authorized** engagement, extract API keys, hardcoded credentials, undocumented endpoints, and embedded PII from mobile app binaries. Mobile apps frequently contain hardcoded secrets that grant access to backend APIs, cloud storage, or administrative functions that expose real user data. All analysis is static (no emulation/dynamic execution required for the core findings). The app binary is public (available on Play Store/App Store) so downloading and decompiling it is within bug bounty scope.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Downloading the public app binary from Play Store / App Store / APKPure | Downloading apps from unofficial or unauthorized sources |
| Decompiling the binary and reading the source code for hardcoded secrets | Using discovered credentials to access systems beyond what the engagement authorizes |
| Testing discovered API endpoints with your own test account | Accessing real user data via discovered admin credentials or backend APIs |
| Reporting hardcoded secrets with partial masking as evidence | Publishing or distributing discovered credentials outside the report |

## Phase 1: APK acquisition and initial analysis

```bash
# Method 1: Download directly from APKPure (browser) or use gplaycli
# Method 2: Extract from a connected device
# adb pull /data/app/<package-name>-1/base.apk ./target.apk

# Check file type and basic info
file target.apk
unzip -l target.apk | head -40

# Get package name, version, permissions from manifest
apktool d target.apk -o target_decompiled/
cat target_decompiled/AndroidManifest.xml | grep -E "package|versionName|permission|activity|service|receiver|provider"

# Check declared permissions for sensitive access
grep -E "READ_CONTACTS|READ_SMS|READ_CALL_LOG|ACCESS_FINE_LOCATION|CAMERA|READ_EXTERNAL_STORAGE" target_decompiled/AndroidManifest.xml
```

## Phase 1b: jadx — decompile APK to readable Java source

```bash
# jadx gives far more readable output than apktool's smali code
# apktool (Phase 1) is for manifest/resources; jadx is for logic/secrets

jadx target.apk -d target_java/ --threads-count 4 2>/dev/null
echo "Decompiled Java files: $(find target_java/ -name '*.java' | wc -l)"

# Browse the source
ls target_java/sources/
# Find main application package
find target_java/sources/ -name "*.java" | head -20

# jadx also decompiles to a directory structure matching the package
# Sources are in: target_java/sources/<package-name>/

# Check for obfuscation (if class names are single letters → obfuscated)
find target_java/sources/ -name "*.java" | head -5 | xargs head -3 2>/dev/null
```

## Phase 2: Hardcoded secret discovery

```bash
# Run trufflehog on decompiled source
trufflehog filesystem ./target_decompiled/ --json > secrets.json
cat secrets.json | jq '.SourceMetadata.Data.Filesystem.file + ": " + .Raw'

# Manual grep for common secret patterns
cd target_decompiled/

# API keys and tokens
grep -r "api_key\|apikey\|api-key\|API_KEY\|APIKey" . --include="*.java" --include="*.kt" --include="*.smali" --include="*.xml" -l
grep -r "Bearer \|token\|secret\|password\|passwd\|credential" . --include="*.java" --include="*.kt" -l

# Cloud provider credentials
grep -r "AKIA[A-Z0-9]{16}\|aws_access\|aws_secret\|AWSAccessKeyId" . -r     # AWS
grep -r "AIza[0-9A-Za-z\-_]{35}" . -r                                         # Google API key
grep -r "sk_live_\|sk_test_\|pk_live_\|pk_test_" . -r                        # Stripe
grep -r "xox[baprs]-[0-9a-zA-Z]{10,48}" . -r                                  # Slack token
grep -r "ghp_[A-Za-z0-9]{36}\|github_pat_" . -r                               # GitHub token
grep -r "SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}" . -r                   # SendGrid
grep -r "EAACEdEose0cBA[0-9A-Za-z]+" . -r                                     # Facebook token

# Firebase configuration (high value — often gives real user data access)
grep -r "firebase\|firebaseapp\|firebaseio\|googleapis" . -r
find . -name "google-services.json" -o -name "GoogleService-Info.plist"
# If found, check if Firestore/Realtime DB rules allow unauthenticated read
```

## Phase 3: Firebase and cloud storage exploitation

```bash
# If Firebase config found (google-services.json)
cat google-services.json | jq '{project_id, api_key: .client[0].api_key[0].current_key, database_url: .project_info.firebase_url}'

# Test Firestore unauthenticated read
FIREBASE_URL="https://<project-id>-default-rtdb.firebaseio.com"
curl -s "${FIREBASE_URL}/.json?shallow=true" | jq .
# If data returned without auth → unauthenticated Firebase database (Critical)

# Test specific collection paths
curl -s "${FIREBASE_URL}/users.json?shallow=true" | jq .
curl -s "${FIREBASE_URL}/orders.json?shallow=true" | jq .
# Any non-null response = unauthenticated access to real user data

# Firebase Storage bucket test
STORAGE_BUCKET=$(cat google-services.json | jq -r '.project_info.storage_bucket')
curl -s "https://storage.googleapis.com/storage/v1/b/${STORAGE_BUCKET}/o" | jq '.items[].name'
# If file listing returned without auth → public storage bucket

# AWS credentials in app → test S3 access
aws configure set aws_access_key_id <found-key>
aws configure set aws_secret_access_key <found-secret>
aws s3 ls s3://<target-bucket>/ 2>&1
```

## Phase 4: Undocumented API endpoint discovery

```bash
# Extract all URLs and API endpoints from decompiled code
grep -r "https://\|http://\|/api/\|/v1/\|/v2/" target_decompiled/ \
  --include="*.java" --include="*.kt" --include="*.smali" --include="*.xml" \
  -h | grep -oE "(https?://[^\"' <>)]+|/api/[^\"' <>)]+|/v[0-9]+/[^\"' <>)]+)" \
  | sort -u > endpoints.txt

cat endpoints.txt

# Look for admin endpoints, internal paths
grep -E "admin|internal|debug|test|staging|v0|beta|management|backoffice|staff|support|export|dump" endpoints.txt

# Check for hardcoded base URLs pointing to staging/dev environments
grep -r "staging\|dev\.\|test\.\|uat\.\|internal\." target_decompiled/ \
  --include="*.java" --include="*.kt" -h | grep -oE "https?://[^\"' <>)]+" | sort -u
```

## Phase 5: SSL pinning and certificate identification

```bash
# Check if SSL pinning is implemented (affects dynamic testing)
grep -r "CertificatePinner\|TrustManager\|X509TrustManager\|checkServerTrusted\|pinnedCertificates\|SSLContext" \
  target_decompiled/ --include="*.java" --include="*.kt" -l

# If SSL pinning present, check for pinning bypass indicators (debugging)
grep -r "debug\|BuildConfig.DEBUG\|allowAllHostnames\|ALLOW_ALL_HOSTNAME_VERIFIER" \
  target_decompiled/ --include="*.java" --include="*.kt" -l

# Extract embedded certificates
find target_decompiled/ -name "*.pem" -o -name "*.cer" -o -name "*.crt" -o -name "*.der" | head
```

## Phase 6: Sensitive data in assets and resources

```bash
# Check assets folder for config files, databases, keys
ls target_decompiled/assets/
find target_decompiled/assets/ -type f | head -30
cat target_decompiled/assets/*.json 2>/dev/null | python3 -m json.tool

# Check raw resources
find target_decompiled/res/raw/ -type f 2>/dev/null
find target_decompiled/res/xml/ -name "*.xml" -exec grep -l "key\|secret\|token\|password\|api" {} \;

# Check strings.xml for hardcoded sensitive values
grep -E "key|secret|token|password|api|url|endpoint|firebase|aws|stripe" target_decompiled/res/values/strings.xml

# Look for embedded SQLite databases
find target_decompiled/ -name "*.db" -o -name "*.sqlite" -o -name "*.sqlite3"
# If found: sqlite3 found.db ".tables" && sqlite3 found.db "SELECT * FROM users LIMIT 5"
```

## Phase 7: iOS IPA analysis

```bash
# Extract IPA (rename to .zip and unzip)
cp target.ipa target.zip && unzip target.zip -d target_ipa/
cd target_ipa/Payload/*.app/

# Binary strings extraction
strings <BinaryName> | grep -E "https?://|api_key|secret|token|password|firebase|AWS"

# Info.plist analysis
cat Info.plist | grep -E "URL|Key|Token|Secret|API|Firebase|AWSAccessKey"

# Check for embedded .plist config files
find . -name "*.plist" -exec grep -l "key\|secret\|token\|api" {} \;

# Check bundled JS (React Native apps)
find . -name "main.jsbundle" -exec strings {} \; | grep -E "api_key|secret|token|password" | head -20
```

## Phase 8: React Native / Flutter app analysis

```bash
# React Native: main.jsbundle contains all JS source
find target_decompiled/ -name "*.bundle" -o -name "index.android.bundle" | head

# Deobfuscate/pretty-print the bundle
node -e "const f=require('fs');const c=f.readFileSync('index.android.bundle','utf8');f.writeFileSync('bundle_pretty.js',c);"
grep -E "apiKey|secretKey|baseUrl|endpoint|password|token" bundle_pretty.js | head -30

# Flutter: extract dart snapshot
# strings <binary> | grep -E "https://|api_key|secret" > flutter_strings.txt
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| apktool | APK decompilation to smali + resources + AndroidManifest.xml | Available in image |
| jadx | APK → readable Java source for secret hunting | Available after rebuild |
| trufflehog | Automated secret scanning across decompiled source tree | Available in image |
| strings | Binary string extraction for IPA/native lib analysis | Always available |
| sqlite3 | Embedded database analysis | Always available |
| grep | Pattern-based secret search in source files | Always available |

## Completion self-check

- [ ] APK/IPA was decompiled and all source files are available for analysis.
- [ ] trufflehog was run against the decompiled directory; all hits were reviewed.
- [ ] Manual grep was run for all major cloud provider credential patterns.
- [ ] Firebase configuration was extracted and tested for unauthenticated database/storage access.
- [ ] All URLs and API endpoints were extracted and undocumented/admin endpoints were noted.
- [ ] strings.xml and assets were checked for hardcoded sensitive values.
- [ ] Any discovered credentials were tested against the target API (read-only, authorized scope only).
- [ ] Evidence includes the file path, line number, and partial masked value of each hardcoded secret.
