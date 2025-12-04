import json
import psycopg2
from psycopg2.extras import execute_values
from datetime import datetime
import os
import re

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
FILE_PATH = os.path.join(BASE_DIR, r"..\NEW JSONS\cert_kb_final.json")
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
# 🔍 Helper - Extract Date
# =======================
def extract_date(text):
    if not text:
        return None
    m = re.search(r"\d{4}-\d{2}-\d{2}", text)
    return m.group() if m else None

# =======================
# 🔄 Convert each CERT KB entry → 1 row per VU record
# =======================
for v in data.get("vulnerabilities", []):
    external_id = v.get("vuId")
    title = v.get("title")
    desc = v.get("description")

    cvss = v.get("cvss")
    if cvss and isinstance(cvss, dict):
        cvss_score = float(cvss.get("baseScore")) if cvss.get("baseScore") else None
        cvss_vector = cvss.get("vectorString")
    else:
        cvss_score = None
        cvss_vector = None

    # Severity only from CVSS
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

    # Use NULL if missing/empty
    cwe_list = v.get("cwe_list") or None
    cwe_ids = v.get("cwe_ids") or None
    vendors = v.get("vendors") or None
    products = v.get("products") or None
    tags = v.get("tags") or None

    affected_count = len(products) if products else None

    references = v.get("references") or None
    references_count = len(references) if references else None
    references_jsonb = json.dumps(references) if references else None

    published_raw = extract_date(v.get("published") or extract_date(title))
    published_date = datetime.strptime(published_raw, "%Y-%m-%d") if published_raw else None

    data_version = v.get("data_version") or None
    metadata_jsonb = json.dumps(v) if v else None

    detail_url = v.get("detailUrl") or None

    records.append((
        external_id,
        title,
        desc,
        "CERT KB",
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
        "cert_kb",   # ✅ source_name you requested
        published_date,
        now,
        now,
        data_version,
        metadata_jsonb,
        "cert_kb"
    ))

# =======================
# 📥 Bulk Insert Into PostgreSQL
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
    execute_values(cur, insert_query, records[i:i + BATCH_SIZE])
    conn.commit()
    print(f"✅ Inserted batch {i//BATCH_SIZE+1} / {total_batches}")

cur.close()
conn.close()

print("🎯 CERT KB insertion completed successfully!")
