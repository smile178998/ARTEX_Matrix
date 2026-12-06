---
name: file-metadata
description: "Invoke this skill when the target accepts file uploads (images, PDFs, Office documents, videos) and the task is finding PII exposure through file metadata: EXIF data in photos (GPS coordinates, device serial number, timestamp), PDF metadata (author name, company, software version, revision history), Office document properties (author, last modified by, company, revision count), and cases where the platform fails to strip metadata before storing or serving user-uploaded files. Bug bounty and authorized engagement use only."
---

# File Metadata PII Exposure

Under an **authorized** engagement, test whether the platform strips sensitive metadata from user-uploaded files before storing or serving them. EXIF metadata in photos can contain GPS coordinates that reveal a user's home address or precise location; PDF and Office metadata expose the author's full name, company, software version, and revision history. Platforms that fail to strip this metadata expose users' PII without their knowledge. Test with files you create and upload yourself — never download other users' files to extract their metadata.

## Boundaries

| Allowed | Prohibited |
|---|---|
| Uploading test files with embedded metadata you created and verifying metadata is stripped | Downloading other users' uploaded files to read their metadata |
| Verifying via URL probe that your own uploaded file retains EXIF (HTTP HEAD or GET of your upload) | Bulk-downloading files or enumerating other users' uploads |
| Reporting the finding with one confirming example from your own test upload | Extracting real users' GPS coordinates or identity information |

## Phase 1: Create test files with known metadata

```bash
# Create a JPEG with embedded GPS coordinates and full EXIF data
# Install exiftool if needed: apt install libimage-exiftool-perl
cp /usr/share/pixmaps/debian-logo.png test_upload.jpg 2>/dev/null || \
  convert -size 100x100 xc:white test_upload.jpg 2>/dev/null || \
  curl -s "https://via.placeholder.com/100" -o test_upload.jpg

# Embed rich EXIF metadata into the test file
exiftool -all= test_upload.jpg                                    # strip first (clean base)
exiftool \
  -GPSLatitude="37.7749" -GPSLatitudeRef="N" \
  -GPSLongitude="-122.4194" -GPSLongitudeRef="W" \
  -GPSAltitude="50" \
  -Author="TestUser BugBounty" \
  -Artist="TestUser BugBounty" \
  -Copyright="Test PII Probe 2024" \
  -Make="TestDevice" \
  -Model="TestPhone Pro" \
  -SerialNumber="SN-TEST-12345" \
  -DateTimeOriginal="2024:01:01 12:00:00" \
  test_upload.jpg

# Verify EXIF was written
exiftool test_upload.jpg | grep -E "GPS|Author|Artist|Copyright|Make|Model|Serial"
```

## Phase 2: Upload and check if metadata is preserved

```bash
# Upload to common file upload endpoints
# Profile photo
curl -s -X POST "https://target.example.com/api/user/avatar" \
  -H "Cookie: session=<your-session>" \
  -F "avatar=@test_upload.jpg;type=image/jpeg" | jq .

# Note the returned file URL from the response
FILE_URL=$(curl -s -X POST "https://target.example.com/api/user/avatar" \
  -H "Cookie: session=<your-session>" \
  -F "avatar=@test_upload.jpg" | jq -r '.url // .avatar_url // .file_url // .path')

echo "Uploaded file URL: $FILE_URL"

# Download the processed file and check if metadata was stripped
curl -s "$FILE_URL" -H "Cookie: session=<your-session>" -o downloaded_file.jpg

# Check if metadata survived processing
exiftool downloaded_file.jpg | grep -E "GPS|Author|Artist|Serial|Make|Model"
# If any EXIF fields present → platform does not strip metadata (Finding)
```

## Phase 3: Multiple upload endpoint testing

```bash
ENDPOINTS=(
  "/api/user/avatar"
  "/api/profile/photo"
  "/api/kyc/upload"
  "/api/documents/upload"
  "/api/chat/attachment"
  "/api/post/image"
  "/api/product/image"
  "/api/support/attachment"
)

for endpoint in "${ENDPOINTS[@]}"; do
  echo "=== Testing $endpoint ==="
  response=$(curl -s -X POST "https://target.example.com${endpoint}" \
    -H "Cookie: session=<your-session>" \
    -F "file=@test_upload.jpg;type=image/jpeg" 2>/dev/null)
  
  file_url=$(echo "$response" | jq -r '.url // .file_url // .path // empty' 2>/dev/null)
  
  if [ -n "$file_url" ]; then
    curl -s "$file_url" -o "test_${endpoint//\//_}.jpg" 2>/dev/null
    gps_data=$(exiftool "test_${endpoint//\//_}.jpg" 2>/dev/null | grep "GPS")
    if [ -n "$gps_data" ]; then
      echo "METADATA NOT STRIPPED on $endpoint: $gps_data"
    else
      echo "Metadata stripped on $endpoint (safe)"
    fi
  fi
done
```

## Phase 4: PDF metadata testing

```bash
# Create a test PDF with metadata
# Method 1: using Python (always available)
python3 -c "
import io
try:
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import letter
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setAuthor('TestUser BugBounty')
    c.setTitle('PII Metadata Test')
    c.setSubject('Bug Bounty Probe')
    c.setCreator('TestSoftware 2024 - Company: TestOrg')
    c.drawString(100, 750, 'Test file for metadata stripping verification')
    c.save()
    with open('test_upload.pdf', 'wb') as f:
        f.write(buf.getvalue())
    print('PDF created')
except ImportError:
    print('reportlab not available, use existing PDF')
"

# Or embed metadata into an existing PDF with exiftool
exiftool \
  -Author="John Doe BugBounty" \
  -Creator="Microsoft Word - Company: TestCorp" \
  -Producer="TestSoftware Pro" \
  -Subject="Confidential Internal Document" \
  -Keywords="ssn, nid, personal, confidential" \
  test_upload.pdf

# Upload to document/invoice/report upload endpoints
curl -s -X POST "https://target.example.com/api/documents/upload" \
  -H "Cookie: session=<your-session>" \
  -F "document=@test_upload.pdf;type=application/pdf" | jq .

# Check returned PDF for metadata
FILE_URL=$(curl -s -X POST "https://target.example.com/api/documents/upload" \
  -H "Cookie: session=<your-session>" \
  -F "document=@test_upload.pdf" | jq -r '.url // .path')

curl -s "$FILE_URL" -H "Cookie: session=<your-session>" -o downloaded.pdf
exiftool downloaded.pdf | grep -E "Author|Creator|Subject|Producer|Keywords|Company|Manager"
```

## Phase 5: Office document metadata

```bash
# Create a test .docx with embedded metadata using Python
python3 -c "
try:
    from docx import Document
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    doc = Document()
    doc.add_paragraph('Test document for metadata verification')
    # Set core properties
    core = doc.core_properties
    core.author = 'John Doe - TestCompany Inc'
    core.last_modified_by = 'Jane Smith - HR Department'
    core.company = 'TestCorp International'
    core.title = 'Employee PII Export - Confidential'
    core.subject = 'User Data Export'
    core.revision = 15
    doc.save('test_upload.docx')
    print('DOCX created')
except ImportError:
    print('python-docx not available')
"

# Upload .docx to file upload endpoints
curl -s -X POST "https://target.example.com/api/documents/upload" \
  -H "Cookie: session=<your-session>" \
  -F "file=@test_upload.docx;type=application/vnd.openxmlformats-officedocument.wordprocessingml.document" | jq .

# Check returned docx for metadata (docx is a zip file)
curl -s "$FILE_URL" -o downloaded.docx
unzip -p downloaded.docx docProps/core.xml | xmllint --format - 2>/dev/null | \
  grep -E "creator|lastModifiedBy|company|title|subject|description"
```

## Phase 6: GPS coordinate impact assessment

If GPS metadata survives, demonstrate the impact:

```bash
# Extract GPS from downloaded file
exiftool downloaded_file.jpg | grep -E "GPS Latitude|GPS Longitude|GPS Position"
# GPS Latitude: 37 deg 46' 29.64" N
# GPS Longitude: 122 deg 25' 9.84" W
# This is the precise home/work location of whoever uploaded the photo

# Convert DMS to decimal degrees for impact demonstration
# 37°46'29.64"N, 122°25'9.84"W → 37.7749, -122.4194
# Google Maps link for the report (shows the location)
echo "https://maps.google.com/?q=37.7749,-122.4194"

# Real-world impact in the report:
# "Photos uploaded by users to [feature] retain GPS EXIF data.
# A user who uploads a selfie from their home reveals their home address.
# An attacker who can access the uploaded file (e.g., via IDOR) obtains the user's location."
```

## Phase 7: Thumbnail and secondary processing

```bash
# Some platforms strip main EXIF but preserve it in auto-generated thumbnails
THUMB_URLS=(
  "${FILE_URL/\.jpg/_thumb.jpg}"
  "${FILE_URL}_thumbnail"
  "${FILE_URL}?size=small"
  "${FILE_URL}?w=100&h=100"
  "${FILE_URL/uploads/thumbnails}"
)

for thumb in "${THUMB_URLS[@]}"; do
  curl -s "$thumb" -o thumb_test.jpg 2>/dev/null
  if [ -s thumb_test.jpg ]; then
    gps=$(exiftool thumb_test.jpg 2>/dev/null | grep GPS)
    [ -n "$gps" ] && echo "GPS in thumbnail $thumb: $gps"
  fi
done
```

## Phase 8: pdfinfo and reportlab — deeper PDF metadata testing

```bash
# pdfinfo (poppler-utils) gives cleaner PDF metadata output than exiftool
pdfinfo test_upload.pdf
# Output: Title, Author, Creator, Producer, CreationDate, ModDate, etc.

# After uploading and downloading:
pdfinfo downloaded.pdf
# Check if Author, Creator, Producer fields survived the platform's processing

# Create a richer test PDF using reportlab (Python)
python3 - << 'PYEOF'
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter

c = canvas.Canvas("/tmp/test_meta.pdf", pagesize=letter)
c.setAuthor("John Doe - TestCompany HQ")
c.setTitle("Employee Personal Records Export")
c.setSubject("Confidential PII Data")
c.setCreator("HR System v2.4 - Internal Tool")
c.setKeywords("ssn, national_id, dob, address, phone")
c.drawString(100, 750, "PII metadata test file for bug bounty")
c.save()
print("Test PDF with rich metadata created: /tmp/test_meta.pdf")
PYEOF

pdfinfo /tmp/test_meta.pdf
# Then upload /tmp/test_meta.pdf and check if pdfinfo on downloaded shows the fields
```

## Tools

| Tool | Use | Notes |
|------|-----|-------|
| exiftool | EXIF read/write for all file types (images, PDF, Office) | Available in image |
| pdfinfo | PDF metadata extraction (poppler-utils) | Available after rebuild |
| xmllint | Extract/format Office document XML metadata | Available after rebuild |
| curl | File upload and download | Always available |
| python3 + python-docx | DOCX metadata embedding | Available in image |
| python3 + reportlab | Test PDF creation with rich author/company metadata | Available after rebuild |
| ImageMagick (convert) | Test image creation for EXIF embedding | Available in image |

## Completion self-check

- [ ] Test files with rich EXIF metadata were created (GPS, author, device info).
- [ ] All file upload endpoints were identified and tested.
- [ ] Downloaded files were analyzed with exiftool for surviving metadata.
- [ ] PDF and Office document upload endpoints were tested separately.
- [ ] Thumbnail/resized versions were checked for metadata survival.
- [ ] GPS coordinates impact was assessed (home/work location disclosure).
- [ ] Evidence includes: exiftool output of test upload before and after, with the GPS/author fields that survived.
- [ ] Only your own test-created files were used; no real user uploads were downloaded.
