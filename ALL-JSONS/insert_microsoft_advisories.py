import requests
import json
import psycopg2
from psycopg2.extras import execute_batch
from datetime import datetime

# =======================
# 📡 Database Config
# =======================
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "Threat-Intelligence-Database-Schema",
    "user": "postgres",
    "password": "root@123"
}

# =======================
# 📝 Insert Query
# =======================
INSERT_QUERY = """
INSERT INTO "Storing-Threat-Data".cves (
    external_id, title, description, category, severity,
    cvss_score, cvss_vector, cwe_list, cwe_ids,
    vendors, products, affected_products_count,
    references_count, "references", tags,
    original_source_url, actual_url, source_name,
    published_date, last_updated_from_source,
    ingested_at, data_version, metadata, source
) VALUES (
    %(external_id)s, %(title)s, %(description)s, %(category)s, %(severity)s,
    %(cvss_score)s, %(cvss_vector)s, %(cwe_list)s, %(cwe_ids)s,
    %(vendors)s, %(products)s, %(affected_products_count)s,
    %(references_count)s, %(references)s, %(tags)s,
    %(original_source_url)s, %(actual_url)s, %(source_name)s,
    %(published_date)s, %(last_updated_from_source)s,
    %(ingested_at)s, %(data_version)s, %(metadata)s, %(source)s
)
ON CONFLICT (external_id) DO NOTHING;
"""

# =======================
# 🧰 Helper Functions
# =======================

def fetch_cvrf(url: str) -> dict:
    """Fetch CVRF data from MSRC API."""
    headers = {"Accept": "application/json"}
    r = requests.get(url, headers=headers)
    r.raise_for_status()
    return r.json()

def parse_vulnerability(vuln: dict, published_date: datetime, cvrf_url: str) -> dict:
    """Map CVRF vulnerability fields to DB columns."""
    cve = vuln.get("CVE") or f"MSRC-{hash(vuln.get('Title','unknown'))}"
    title = vuln.get("Title", "No Title Provided")

    # Description
    description = ""
    if "Notes" in vuln and vuln["Notes"]:
        if isinstance(vuln["Notes"], list):
            description = vuln["Notes"][0].get("Value", "")
        else:
            description = str(vuln["Notes"])

    # CVSS
    cvss_score, cvss_vector = None, None
    if "CVSSScoreSets" in vuln and vuln["CVSSScoreSets"]:
        cvss_score = vuln["CVSSScoreSets"][0].get("BaseScore")
        cvss_vector = vuln["CVSSScoreSets"][0].get("Vector")

    # Products
    products = []
    if "ProductStatuses" in vuln:
        for ps in vuln["ProductStatuses"]:
            if isinstance(ps.get("ProductID"), list):
                products.extend(ps.get("ProductID"))

    # References
    references = vuln.get("References", [])
    if not isinstance(references, str):
        references = json.dumps(references)
    references_count = len(json.loads(references)) if references else 0

    # Severity
    severity = None
    if "Threats" in vuln and vuln["Threats"]:
        for threat in vuln["Threats"]:
            if threat.get("Type") == "Impact":
                severity = threat.get("Description")
                break

    return {
        "external_id": cve,
        "title": title,
        "description": description,
        "category": "msrc",
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cwe_list": [cve],
        "cwe_ids": [cve],
        "vendors": ["Microsoft"],
        "products": products,
        "affected_products_count": len(products),
        "references_count": references_count,
        "references": references,
        "tags": [],
        "original_source_url": cvrf_url,
        "actual_url": cvrf_url,
        "source_name": "msrc",
        "published_date": published_date,
        "last_updated_from_source": datetime.utcnow(),
        "ingested_at": datetime.utcnow(),
        "data_version": None,
        "metadata": json.dumps(vuln),
        "source": "msrc"
    }

def sanitize_record(record: dict) -> dict:
    """
    Convert any nested dict or list to JSON strings except array columns.
    Ensures psycopg2 can adapt all values properly.
    """

    def ensure_serializable(value):
        if isinstance(value, (dict, list)):
            return json.dumps(value)
        return value

    # Columns we intentionally keep as arrays
    array_cols = ["cwe_list", "cwe_ids", "vendors", "products", "tags"]

    for key, value in record.items():
        if key in array_cols:
            # If it's a dict, dump it into a single-element array as JSON
            if isinstance(value, dict):
                record[key] = [json.dumps(value)]
            elif isinstance(value, list):
                record[key] = [str(v) if not isinstance(v, (dict, list)) else json.dumps(v) for v in value]
            elif value is None:
                record[key] = []
            else:
                record[key] = [str(value)]
        else:
            record[key] = ensure_serializable(value)

    return record


# =======================
# 🚀 Main Execution
# =======================
def main():
    print("[*] Loading microsoft_advisories.json...")
    with open("microsoft_advisories.json", "r") as f:
        data = json.load(f)
        advisories = data.get("value", [])

    conn = psycopg2.connect(**DB_CONFIG)
    cur = conn.cursor()

    batch = []
    total_inserted = 0

    for adv in advisories:
        cvrf_url = adv.get("CvrfUrl")
        if not cvrf_url:
            continue

        published_date_str = adv.get("InitialReleaseDate")
        published_date = datetime.fromisoformat(
            published_date_str.replace("Z", "+00:00")
        ) if published_date_str else None

        print(f"[*] Fetching CVRF data from: {cvrf_url}")
        try:
            cvrf_data = fetch_cvrf(cvrf_url)
        except Exception as e:
            print(f"[!] Failed to fetch {cvrf_url}: {e}")
            continue

        for vuln in cvrf_data.get("Vulnerability", []):
            record = parse_vulnerability(vuln, published_date, cvrf_url)
            record = sanitize_record(record)
            batch.append(record)

        if len(batch) >= 500:
            try:
                execute_batch(cur, INSERT_QUERY, batch)
                conn.commit()
                total_inserted += len(batch)
                print(f"[+] Inserted {len(batch)} records...")
            except Exception as e:
                print(f"[❌] Batch insert failed: {e}")
                conn.rollback()
            batch = []

    # Final batch
    if batch:
        try:
            execute_batch(cur, INSERT_QUERY, batch)
            conn.commit()
            total_inserted += len(batch)
            print(f"[+] Inserted {len(batch)} final records.")
        except Exception as e:
            print(f"[❌] Final insert failed: {e}")
            conn.rollback()

    cur.close()
    conn.close()
    print(f"✅ Finished inserting total {total_inserted} records into cves table.")

if __name__ == "__main__":
    main()
