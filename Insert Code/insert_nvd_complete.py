import json
import psycopg2
from psycopg2.extras import execute_values
from datetime import datetime
import os
#source name nvd
# =======================
# 🛠 PostgreSQL Configuration
# =======================
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "Threat-Intelligence-Database-Schema",
    "user": "postgres",
    "password": "root@123"
}

# =======================
# 📂 JSON File Path
# =======================
BASE_DIR = os.path.dirname(__file__)
FILE_PATH = os.path.join(BASE_DIR, r"..\NEW JSONS\nvd_complete.json")
FILE_PATH = os.path.normpath(FILE_PATH)

print(f"📌 Loading JSON from: {FILE_PATH}")

if not os.path.exists(FILE_PATH):
    raise FileNotFoundError(f"❌ JSON file NOT FOUND at: {FILE_PATH}")

# =======================
# 📖 Load JSON
# =======================
with open(FILE_PATH, "r", encoding="utf-8") as f:
    data = json.load(f)

records = []
now = datetime.utcnow()

# =======================
# 🔄 Convert each CVE → 1 row
# =======================
for cve in data.get("apiCVEs", []):
    external_id = cve.get("cveId")
    title = external_id
    description = " ".join(cve.get("descriptions") or []) or None

    # CVSS
    cvss_info = cve.get("cvss", {}).get("primary")
    if cvss_info and isinstance(cvss_info, dict):
        cvss_score = float(cvss_info.get("baseScore")) if cvss_info.get("baseScore") is not None else None
        cvss_vector = cvss_info.get("vectorString")
    else:
        cvss_score = None
        cvss_vector = None

    # Severity from CVSS
    if cvss_score is None:
        severity = None
    elif cvss_score >= 9.0:
        severity = "CRITICAL"
    elif cvss_score >= 7.0:
        severity = "HIGH"
    elif cvss_score >= 4.0:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    cwe_list = cve.get("weaknesses") or None
    cwe_ids = None
    vendors = None
    products = None
    affected_count = None

    references = cve.get("references") or None
    references_count = len(references) if references else None
    references_jsonb = json.dumps(references) if references else None

    tags = cve.get("cveTags") or None

    published_raw = cve.get("published")
    published_date = datetime.strptime(published_raw[:10], "%Y-%m-%d") if published_raw else None

    last_updated_raw = cve.get("lastModified")
    last_updated = datetime.strptime(last_updated_raw[:10], "%Y-%m-%d") if last_updated_raw else now

    metadata_jsonb = json.dumps(cve)

    detail_url = None

    records.append((
    external_id,
    title,
    description,
    "NVD",
    severity,
    cvss_score,
    cvss_vector,
    cwe_list,
    cwe_ids,
    vendors,
    products,
    affected_count,
    references_count,
    references_jsonb,
    tags,
    detail_url,
    detail_url,
    "nvd_complete",  # <-- updated source_name
    published_date,
    last_updated,
    now,
    data.get("data_version") or "1.0",
    metadata_jsonb,
    "nvd_complete"   # <-- updated source
))


# =======================
# 📥 Bulk Insert
# =======================
conn = psycopg2.connect(**DB_CONFIG)
cur = conn.cursor()

insert_query = """
INSERT INTO "Storing-Threat-Data".cves (
    external_id, title, description, category, severity, cvss_score, cvss_vector,
    cwe_list, cwe_ids, vendors, products, affected_products_count, references_count,
    "references", tags, original_source_url, actual_url, source_name, published_date,
    last_updated_from_source, ingested_at, data_version, metadata, source
) VALUES %s
ON CONFLICT (external_id) DO NOTHING;
"""

BATCH_SIZE = 500
total_batches = (len(records) // BATCH_SIZE) + 1

for i in range(0, len(records), BATCH_SIZE):
    execute_values(cur, insert_query, records[i:i+BATCH_SIZE])
    conn.commit()
    print(f"✅ Inserted batch {i//BATCH_SIZE+1} / {total_batches}")

cur.close()
conn.close()
print("🎯 NVD insertion completed successfully!")
