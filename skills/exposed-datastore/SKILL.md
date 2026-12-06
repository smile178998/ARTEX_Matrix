---
name: exposed-datastore
description: "Invoke this skill when the task is finding exposed database and data store instances accessible without authentication on an authorized target: Elasticsearch indices with user PII, Kibana dashboards showing real user data, MongoDB open to internet, Redis with session data, exposed Grafana/Superset/Metabase analytics with user metrics, phpMyAdmin/Adminer without auth, and S3/GCS buckets with database backups or CSV exports containing user records. Bug bounty and authorized engagement use only."
---

# Exposed Data Store Discovery and PII Extraction

Under an **authorized** engagement, find database and analytics services exposed without authentication that contain real user PII. These are often the highest-severity findings in bug bounty programs — a single exposed Elasticsearch index can contain millions of user records. Discovery combines port scanning, subdomain enumeration, and known management interface paths. Access only index listings and one sample document to prove exposure — never download bulk data.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Querying the exposed service to verify it contains user PII (index names, one sample document) | Downloading, copying, or exporting bulk user records |
| Recording index names, record count, and one masked sample as evidence | Running analytics queries that extract real user datasets |
| Verifying the service is unauthenticated (no credentials needed) | Accessing password-protected or authenticated instances |

## Phase 1: Port scan for exposed data stores

```bash
TARGET_HOST="target.example.com"
TARGET_IP=$(dig +short "$TARGET_HOST" | head -1)

# Scan common database ports
nmap -sV -Pn --open -p 9200,9300,5601,27017,27018,6379,5432,3306,8086,8888,3000,4000,5000,8080 \
    "$TARGET_IP" -oN /tmp/datastore_ports.txt

cat /tmp/datastore_ports.txt | grep "open"

# Also scan the IP range around the main IP (adjacent servers)
# Use only within authorized scope
```

## Phase 2: Elasticsearch — most common exposed datastore with PII

```bash
TARGET="https://target.example.com"
# Try common Elasticsearch ports and paths
ES_URLS=(
    "http://${TARGET_HOST}:9200"
    "https://${TARGET_HOST}:9200"
    "http://${TARGET_HOST}:9200"
    "${TARGET}:9200"
    "https://es.${TARGET_HOST#*.}"
    "https://elasticsearch.${TARGET_HOST#*.}"
    "https://search.${TARGET_HOST#*.}"
    "https://logs.${TARGET_HOST#*.}"
)

for es_url in "${ES_URLS[@]}"; do
    echo "Testing: $es_url"
    result=$(curl -s --max-time 5 "${es_url}/" 2>/dev/null)
    
    if echo "$result" | jq -e '.tagline' > /dev/null 2>&1; then
        echo "ELASTICSEARCH FOUND (unauthenticated): $es_url"
        ES_URL="$es_url"
        
        # List all indices
        echo "=== Indices ==="
        curl -s "${ES_URL}/_cat/indices?v&s=docs.count:desc" | head -20
        
        # Find PII-related indices
        echo "=== PII Indices ==="
        curl -s "${ES_URL}/_cat/indices?v" | grep -iE "user|customer|member|patient|employee|order|transaction|kyc|identity|contact|account|person"
        
        break
    fi
done

# If Elasticsearch found, probe PII indices
ES_URL="http://${TARGET_HOST}:9200"

# Check a user-related index
for index in users customers members accounts people patients employees contacts orders; do
    count=$(curl -s "${ES_URL}/${index}/_count" 2>/dev/null | jq -r '.count // 0')
    if [ "$count" -gt "0" ] 2>/dev/null; then
        echo "INDEX ${index}: ${count} records"
        
        # Fetch one sample document (do NOT fetch more)
        curl -s "${ES_URL}/${index}/_search?size=1" | python3 -c "
import sys, json
d = json.load(sys.stdin)
hits = d.get('hits',{}).get('hits',[])
if hits:
    src = hits[0].get('_source',{})
    # Mask PII in output
    def mask(v):
        s = str(v)
        return s[:3]+'***'+s[-2:] if len(s)>5 else '***'
    pii_fields = {k: mask(v) for k,v in src.items() 
                  if any(f in k.lower() for f in ['phone','email','mobile','id','name','address','card','birth','gender','national'])}
    print(json.dumps(pii_fields, indent=2))
    print('Total fields:', list(src.keys()))
" 2>/dev/null
    fi
done
```

## Phase 3: Kibana dashboard — visualizes Elasticsearch data

```bash
TARGET_HOST="target.example.com"

KIBANA_URLS=(
    "http://${TARGET_HOST}:5601"
    "https://${TARGET_HOST}:5601"
    "https://kibana.${TARGET_HOST#*.}"
    "https://logs.${TARGET_HOST#*.}"
    "${TARGET}:5601"
)

for kb_url in "${KIBANA_URLS[@]}"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "${kb_url}/api/status")
    if [ "$status" = "200" ]; then
        echo "KIBANA FOUND: $kb_url"
        
        # Check if login is required
        login_check=$(curl -s "${kb_url}/api/security/login" --max-time 5 | jq -r '.statusCode // .status' 2>/dev/null)
        spaces_check=$(curl -s "${kb_url}/api/spaces/space" --max-time 5)
        
        if echo "$spaces_check" | jq -e '.[0].id' > /dev/null 2>&1; then
            echo "KIBANA UNAUTHENTICATED ACCESS CONFIRMED"
            # List saved dashboards
            curl -s "${kb_url}/api/saved_objects/_find?type=dashboard&per_page=20" | \
                jq '.saved_objects[].attributes.title' 2>/dev/null
        fi
    fi
done
```

## Phase 4: MongoDB — exposed without authentication

```bash
TARGET_HOST="target.example.com"

# Test MongoDB via HTTP admin interface (Mongo 2.x had HTTP on 28017)
curl -s "http://${TARGET_HOST}:28017/" --max-time 5 | grep -i "mongo\|database"

# Test via mongosh if available (for internal network testing)
# mongosh "${TARGET_HOST}:27017" --eval "db.adminCommand({listDatabases:1})" --quiet 2>/dev/null

# Test MongoExpress admin interface
for port in 8081 3000 4000 8080; do
    result=$(curl -s "http://${TARGET_HOST}:${port}/" --max-time 5)
    if echo "$result" | grep -qi "mongo\|database\|collection"; then
        echo "MONGO ADMIN INTERFACE at port $port"
        curl -s "http://${TARGET_HOST}:${port}/db/" --max-time 5 | grep -i "collection\|database"
    fi
done
```

## Phase 5: Redis — session data and cached PII

```bash
TARGET_HOST="target.example.com"

# Redis typically on 6379, also check 6380, 6381
# Test via netcat (no redis-cli needed)
echo -e "INFO server\r\nKEYS *\r\nQUIT\r\n" | nc -w 3 "$TARGET_HOST" 6379 2>/dev/null | head -30

# If Redis responds:
echo "KEYS *" | nc -w 3 "$TARGET_HOST" 6379 2>/dev/null | head -20

# Check for session keys containing PII
echo -e "KEYS sess:*\r\nQUIT\r\n" | nc -w 3 "$TARGET_HOST" 6379 2>/dev/null | head -10
echo -e "KEYS session:*\r\nQUIT\r\n" | nc -w 3 "$TARGET_HOST" 6379 2>/dev/null | head -10

# If session keys found, fetch one (do not fetch more)
echo -e "GET sess:<first-key>\r\nQUIT\r\n" | nc -w 3 "$TARGET_HOST" 6379 2>/dev/null
```

## Phase 6: Analytics and BI tools

```bash
TARGET_HOST="target.example.com"
SESSION="<your-session-cookie>"

# Grafana
for url in "http://${TARGET_HOST}:3000" "https://grafana.${TARGET_HOST#*.}" "${TARGET}:3000"; do
    result=$(curl -s "${url}/api/dashboards/home" --max-time 5)
    if echo "$result" | jq -e '.dashboard' > /dev/null 2>&1; then
        echo "GRAFANA FOUND (check if anonymous access): $url"
        curl -s "${url}/api/datasources" --max-time 5 | jq '.[].name'
        curl -s "${url}/api/search?type=dash-db" --max-time 5 | jq '.[].title'
    fi
done

# Metabase
for url in "http://${TARGET_HOST}:3000/api/session/properties" "https://metabase.${TARGET_HOST#*.}/api/session/properties"; do
    result=$(curl -s "$url" --max-time 5)
    if echo "$result" | jq -e '.engines' > /dev/null 2>&1; then
        echo "METABASE FOUND: $url"
        # Check if setup is not completed (default credentials possible)
        curl -s "${url%/api/session/properties}/api/setup/has_user_setup" --max-time 5 | jq .
    fi
done

# Apache Superset
curl -s "http://${TARGET_HOST}:8088/health" --max-time 5 | grep -i "ok\|healthy"
```

## Phase 7: Database admin interfaces

```bash
TARGET="https://target.example.com"
TARGET_HOST="target.example.com"

# phpMyAdmin
for path in /phpmyadmin /phpMyAdmin /pma /db /mysql /adminer /admin/db; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "${TARGET}${path}/" --max-time 5)
    [ "$status" = "200" ] && echo "DB ADMIN at ${path}: HTTP $status"
done

# Adminer
for path in /adminer /adminer.php /db/adminer.php; do
    result=$(curl -s "${TARGET}${path}" --max-time 5)
    if echo "$result" | grep -qi "adminer\|database server"; then
        echo "ADMINER FOUND at ${path}"
    fi
done

# pgAdmin
curl -s "${TARGET}:5050/" --max-time 5 | grep -i "pgadmin"
curl -s "${TARGET}:5050/pgadmin4/" --max-time 5 | grep -i "pgadmin"
```

## Phase 8: redis-cli direct testing

```bash
TARGET_HOST="target.example.com"

# redis-cli is now available (redis-tools package)
# Test for unauthenticated Redis access
redis-cli -h "$TARGET_HOST" -p 6379 ping 2>/dev/null
# PONG = connected without password

if redis-cli -h "$TARGET_HOST" -p 6379 ping 2>/dev/null | grep -q "PONG"; then
    echo "REDIS UNAUTHENTICATED ACCESS CONFIRMED"
    
    # Count total keys
    redis-cli -h "$TARGET_HOST" -p 6379 DBSIZE
    
    # List session key patterns (do not dump all)
    redis-cli -h "$TARGET_HOST" -p 6379 KEYS "sess:*" 2>/dev/null | head -5
    redis-cli -h "$TARGET_HOST" -p 6379 KEYS "session:*" 2>/dev/null | head -5
    redis-cli -h "$TARGET_HOST" -p 6379 KEYS "user:*" 2>/dev/null | head -5
    redis-cli -h "$TARGET_HOST" -p 6379 KEYS "cache:user*" 2>/dev/null | head -5
    
    # Fetch ONE session to verify PII content
    FIRST_KEY=$(redis-cli -h "$TARGET_HOST" -p 6379 KEYS "sess:*" 2>/dev/null | head -1)
    if [ -n "$FIRST_KEY" ]; then
        redis-cli -h "$TARGET_HOST" -p 6379 GET "$FIRST_KEY" | head -5
    fi
fi

# If password required, try common defaults
for pwd in "" "redis" "password" "123456" "admin" "root"; do
    result=$(redis-cli -h "$TARGET_HOST" -p 6379 -a "$pwd" ping 2>/dev/null)
    if echo "$result" | grep -q "PONG"; then
        echo "Redis accessible with password: '${pwd}'"
        break
    fi
done
```

## Phase 9: S3/GCS/Azure buckets with database exports

```bash
TARGET_NAME="target-company"  # adjust to actual company/product name

# Common bucket naming patterns for database exports
BUCKET_NAMES=(
    "${TARGET_NAME}-backup"
    "${TARGET_NAME}-backups"
    "${TARGET_NAME}-db-backup"
    "${TARGET_NAME}-database"
    "${TARGET_NAME}-export"
    "${TARGET_NAME}-data"
    "${TARGET_NAME}-dumps"
    "${TARGET_NAME}-analytics"
    "${TARGET_NAME}-logs"
    "${TARGET_NAME}-prod-backup"
)

for bucket in "${BUCKET_NAMES[@]}"; do
    # AWS S3
    result=$(curl -s "https://${bucket}.s3.amazonaws.com/" --max-time 5)
    if echo "$result" | grep -q "ListBucketResult\|Contents"; then
        echo "OPEN S3 BUCKET: ${bucket}.s3.amazonaws.com"
        # Look for SQL dumps, CSV exports, database files
        echo "$result" | grep -oP '<Key>[^<]+</Key>' | grep -iE "\.sql|\.csv|\.json|backup|dump|export|users|customers" | head -10
    fi
    
    # GCS
    result=$(curl -s "https://storage.googleapis.com/${bucket}/" --max-time 5)
    if echo "$result" | grep -q "ListBucketResult\|name"; then
        echo "OPEN GCS BUCKET: ${bucket}"
        echo "$result" | grep -oP '"name"\s*:\s*"[^"]*"' | grep -iE "\.sql|\.csv|\.json|backup|dump|export|users" | head -10
    fi
done
```

## Phase 10: boto3 / google-cloud-storage Python S3/GCS access

```python
#!/usr/bin/env python3
# Test S3 bucket for unauthenticated read access
import boto3
from botocore import UNSIGNED
from botocore.client import Config

TARGET_NAME = "target-company"  # adjust to actual target name

BUCKET_NAMES = [
    f"{TARGET_NAME}-backup", f"{TARGET_NAME}-backups",
    f"{TARGET_NAME}-db", f"{TARGET_NAME}-database",
    f"{TARGET_NAME}-export", f"{TARGET_NAME}-data",
    f"{TARGET_NAME}-dumps", f"{TARGET_NAME}-prod",
    f"{TARGET_NAME}-users", f"{TARGET_NAME}-customers",
]

s3 = boto3.client("s3", config=Config(signature_version=UNSIGNED), region_name="us-east-1")

for bucket in BUCKET_NAMES:
    try:
        resp = s3.list_objects_v2(Bucket=bucket, MaxKeys=10)
        objects = resp.get("Contents", [])
        if objects:
            print(f"OPEN S3 BUCKET: s3://{bucket}/")
            for obj in objects:
                key = obj["Key"]
                size = obj["Size"]
                # Look for database exports
                if any(ext in key.lower() for ext in [".sql", ".csv", ".json", ".bak", "backup", "dump", "export"]):
                    print(f"  POTENTIAL DB EXPORT: {key} ({size} bytes)")
    except Exception as e:
        if "NoSuchBucket" not in str(e) and "AccessDenied" not in str(e):
            print(f"  {bucket}: {e}")

# GCS bucket testing
from google.cloud import storage as gcs
from google.auth.credentials import AnonymousCredentials

client = gcs.Client(project="test", credentials=AnonymousCredentials())
for bucket_name in BUCKET_NAMES:
    try:
        bucket = client.get_bucket(bucket_name)
        blobs = list(client.list_blobs(bucket_name, max_results=10))
        if blobs:
            print(f"OPEN GCS BUCKET: gs://{bucket_name}/")
            for blob in blobs:
                if any(ext in blob.name.lower() for ext in [".sql", ".csv", "backup", "dump", "users"]):
                    print(f"  DB EXPORT: {blob.name}")
    except Exception as e:
        if "404" not in str(e) and "403" not in str(e):
            pass
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| curl | HTTP probe for all services | Always available |
| nmap | Port scan for exposed database ports | Available in image |
| redis-cli | Direct Redis testing (unauthenticated access, key enumeration) | Available after rebuild |
| nc (netcat) | Redis raw protocol fallback | Available in image |
| nuclei | Exposed panel detection templates | `nuclei -t exposed-panels/ -t misconfiguration/` |
| jq | Elasticsearch/Kibana response parsing | Always available |
| boto3 | Unauthenticated S3 bucket access verification | Available after rebuild |
| google-cloud-storage | GCS bucket access verification | Available after rebuild |

## Completion self-check

- [ ] Common database ports (9200, 5601, 27017, 6379, 5432, 3306) were scanned on the target host.
- [ ] Common Elasticsearch, Kibana, Grafana, Metabase, and Superset paths were probed.
- [ ] Database admin interfaces (phpMyAdmin, Adminer, pgAdmin) were checked on common paths.
- [ ] Redis was tested for unauthenticated access via netcat on port 6379.
- [ ] Common S3/GCS bucket names for database exports were checked.
- [ ] Any exposed service was verified as unauthenticated before recording as a finding.
- [ ] Evidence includes service URL, index/collection name, record count, and one masked sample.
- [ ] No bulk data was downloaded; access was proven with the minimum confirming query.
