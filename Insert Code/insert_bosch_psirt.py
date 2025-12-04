import json
import psycopg2
from psycopg2.extras import execute_values
from datetime import datetime
import re
import os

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
# 📂 Resolve JSON file path
# =======================
BASE_DIR = os.path.dirname(__file__)
FILE_PATH = os.path.join(BASE_DIR, r"..\NEW JSONS\bosch_psirt_csaf_full.json")
FILE_PATH = os.path.normpath(FILE_PATH)

if not os.path.exists(FILE_PATH):
    raise FileNotFoundError(f"❌ JSON file NOT FOUND at: {FILE_PATH}")

print(f"📌 Loading JSON from: {FILE_PATH}")

with open(FILE_PATH, "r", encoding="utf-8") as file:
    data = json.load(file)

records = []
ingested_at = datetime.utcnow()

# =======================
# 🔍 Robust date extractor
# =======================
def extract_date(text):
    if not text:
        return None
    match = re.search(r"\d{4}-\d{2}-\d{2}", text)
    return datetime.strptime(match.group(), "%Y-%m-%d") if match else None

# =======================
# 🔄 Convert advisory entries into CVE table rows
# =======================
for adv in data.get("advisories", []):
    title = adv.get("pageTitle") or adv.get("title") or "No Title"
    description = adv.get("description")
    source_url = adv.get("url")
    published_date = extract_date(adv.get("publicationDate"))
    last_updated = extract_date(adv.get("lastUpdate"))
    cve_list = adv.get("cveIds", [])
    references = adv.get("references", [])
    cvss_scores = adv.get("cvssBaseScores", [])
    cvss_score = float(cvss_scores[0]) if cvss_scores else None
    severity = adv.get("severity") or ("HIGH" if cvss_score and cvss_score >= 7 else "MEDIUM")
    tags = adv.get("tags")

    for cve in cve_list:
        records.append((
            cve,
            title,
            description,
            "Bosch Advisory",
            severity,
            cvss_score,
            adv.get("cvssVector"),
            None,
            None,
            ["Bosch"],
            adv.get("products"),
            len(cve_list),
            len(references),
            json.dumps(references) if references else None,
            tags,
            source_url,
            source_url,
            "Bosch PSIRT",
            published_date,
            last_updated,
            ingested_at,
            "1.0",
            json.dumps(adv),
            "Bosch PSIRT Advisor"
        ))

# =======================
# 📥 Bulk Insert Into PostgreSQL
# =======================
conn = psycopg2.connect(**DB_CONFIG)
cursor = conn.cursor()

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
for i in range(0, len(records), BATCH_SIZE):
    batch = records[i:i + BATCH_SIZE]
    execute_values(cursor, insert_query, batch)
    conn.commit()
    print(f"✅ Inserted {i + len(batch)} CVE records...")

cursor.close()
conn.close()
print("🎯 All records inserted successfully!")
