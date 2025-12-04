import json
import psycopg2
from datetime import datetime
import os
from email.utils import parsedate_to_datetime
import uuid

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
jsonl_file_path = os.path.normpath(os.path.join(BASE_DIR, r"..\NEW JSONS\urlhaus_recent.jsonl"))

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
        metadata = obj.get("metadata", {})

        # Extract timestamps
        ingested_at = datetime.fromisoformat(obj.get("ingested_at").replace("Z", "+00:00")) if obj.get("ingested_at") else datetime.utcnow()
        published_date = None
        firstseen = metadata.get("firstseen")
        if firstseen:
            try:
                published_date = datetime.fromisoformat(firstseen)
            except ValueError:
                published_date = None

        # Extract CVSS if present
        cvss_score = metadata.get("cvss_score")
        cvss_vector = metadata.get("cvss_vector")

        # Handle tags as Python list (PostgreSQL array)
        tags = obj.get("tags")
        if tags and not isinstance(tags, list):
            tags = [tags]

        record = {
            "external_id": str(uuid.uuid4()),
            "title": obj.get("title"),
            "description": obj.get("description"),
            "category": obj.get("category"),
            "severity": None,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "cwe_list": None,
            "cwe_ids": None,
            "vendors": None,
            "products": None,
            "affected_products_count": 0,
            "references_count": 1,
            "references": json.dumps([{"url": obj.get("actual_url")}]),
            "tags": tags,
            "original_source_url": obj.get("original_source_url"),
            "actual_url": obj.get("actual_url"),
            "source_name": "urlhaus recent",
            "published_date": published_date,
            "last_updated_from_source": None,
            "ingested_at": ingested_at,
            "data_version": None,
            "metadata": json.dumps(obj),
            "source": "urlhaus"
        }

        cur.execute(insert_query, record)

conn.commit()
cur.close()
conn.close()
print("URLhaus recent JSONL data inserted successfully!")
