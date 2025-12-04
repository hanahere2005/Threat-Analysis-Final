import json
import psycopg2
from datetime import datetime
import os
from email.utils import parsedate_to_datetime
import uuid  # move to top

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
# Paths
# =======================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
jsonl_file_path = os.path.normpath(os.path.join(BASE_DIR, r"..\NEW JSONS\ncsc_bulk_20251129_064629.jsonl"))

if not os.path.exists(jsonl_file_path):
    raise FileNotFoundError(f"JSONL file not found at {jsonl_file_path}")

# =======================
# PostgreSQL Insert Setup
# =======================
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

# =======================
# Insert Data
# =======================
conn = psycopg2.connect(**DB_CONFIG)
cur = conn.cursor()

with open(jsonl_file_path, "r", encoding="utf-8") as f:
    for line in f:
        obj = json.loads(line)

        # Convert pubDate to timestamp
        pub_date = parsedate_to_datetime(obj.get("pubDate")) if obj.get("pubDate") else None

        # Convert ingested_at to datetime
        ingested_at = datetime.fromisoformat(obj.get("ingested_at").replace("Z", "+00:00")) if obj.get("ingested_at") else datetime.utcnow()

        # Generate unique external_id for each row
        record = {
            "external_id": str(uuid.uuid4()),  # generate a unique ID
            "title": obj.get("title"),
            "description": obj.get("description"),
            "category": None,
            "severity": None,
            "cvss_score": None,
            "cvss_vector": None,
            "cwe_list": None,
            "cwe_ids": None,
            "vendors": None,
            "products": None,
            "affected_products_count": 0,
            "references_count": 1,
            "references": json.dumps([{"url": obj.get("link")}]),
            "tags": None,
            "original_source_url": obj.get("link"),
            "actual_url": obj.get("link"),
            "source_name": "ncsc bulk",
            "published_date": pub_date,
            "last_updated_from_source": None,
            "ingested_at": ingested_at,
            "data_version": None,
            "metadata": json.dumps(obj),
            "source": obj.get("source")
        }

        # Insert the row
        cur.execute(insert_query, record)

# Commit all inserts
conn.commit()
cur.close()
conn.close()
print("NCSC JSONL data inserted successfully!")
