import json
import psycopg2
from datetime import datetime
import os

# =======================
# PostgreSQL Configuration
# =======================
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "Threat-Intelligence-Database-Schema",
    "user": "postgres",
    "password": "root@123"
}

# =======================
# Define BASE_DIR
# =======================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Full path to the JSON file
json_file_path = os.path.normpath(os.path.join(BASE_DIR, r"..\NEW JSONS\nvd_data.json"))

# Verify file exists
if not os.path.exists(json_file_path):
    raise FileNotFoundError(f"JSON file not found at {json_file_path}")

# Load JSON data
with open(json_file_path, "r", encoding="utf-8") as f:
    data = json.load(f)

# Continue with your code...


cves = data.get("cves", [])

# Connect to PostgreSQL
conn = psycopg2.connect(**DB_CONFIG)
cur = conn.cursor()

insert_query = """
INSERT INTO "Storing-Threat-Data".cves (
    external_id,
    title,
    description,
    category,
    severity,
    cvss_score,
    cvss_vector,
    cwe_list,
    cwe_ids,
    vendors,
    products,
    affected_products_count,
    references_count,
    "references",
    tags,
    original_source_url,
    actual_url,
    source_name,
    published_date,
    last_updated_from_source,
    ingested_at,
    data_version,
    metadata,
    source
) VALUES (
    %(external_id)s,
    %(title)s,
    %(description)s,
    %(category)s,
    %(severity)s,
    %(cvss_score)s,
    %(cvss_vector)s,
    %(cwe_list)s,
    %(cwe_ids)s,
    %(vendors)s,
    %(products)s,
    %(affected_products_count)s,
    %(references_count)s,
    %(references)s,
    %(tags)s,
    %(original_source_url)s,
    %(actual_url)s,
    %(source_name)s,
    %(published_date)s,
    %(last_updated_from_source)s,
    %(ingested_at)s,
    %(data_version)s,
    %(metadata)s,
    %(source)s
) ON CONFLICT (external_id) DO NOTHING;
"""

for cve in cves:
    cvss = cve.get("cvssV2") or {}
    references = cve.get("references", [])
    cwe_list = cve.get("weaknesses", [])

    # Extract URLs from references
    ref_urls = [r.get("url") for r in references]

    # Aggregate tags from references
    tags = []
    for r in references:
        tags.extend(r.get("tags", []))

    record = {
        "external_id": cve.get("cveId"),
        "title": cve.get("cveId"),
        "description": " ".join(cve.get("descriptions", [])),
        "category": None,
        "severity": cvss.get("baseSeverity"),
        "cvss_score": cvss.get("baseScore"),
        "cvss_vector": cvss.get("vectorString"),
        "cwe_list": cwe_list,
        "cwe_ids": cwe_list,
        "vendors": None,
        "products": None,
        "affected_products_count": 0,
        "references_count": len(references),
        "references": json.dumps(references),
        "tags": tags,
        "original_source_url": references[0]["url"] if references else None,
        "actual_url": references[0]["url"] if references else None,
        "source_name": "nvd data 3",
        "published_date": cve.get("published"),
        "last_updated_from_source": cve.get("lastModified"),
        "ingested_at": datetime.utcnow(),
        "data_version": data.get("extractionDate"),
        "metadata": json.dumps(cve),
        "source": "NVD"
    }

    cur.execute(insert_query, record)

conn.commit()
cur.close()
conn.close()
print(f"Inserted {len(cves)} CVEs into PostgreSQL.")
