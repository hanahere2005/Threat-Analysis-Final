import psycopg2
import re
import requests
import time
from psycopg2.extras import execute_batch
from cvss import CVSS3

# --- DB Config ---
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "Threat-Intelligence-Database-Schema",
    "user": "postgres",
    "password": "root@123"
}

# --- Utility: Extract IDs ---
def extract_ids(cwe_list):
    if not cwe_list:
        return []
    if isinstance(cwe_list, str):
        entries = re.findall(r'(CVE-\d{4}-\d+|CWE-\d+|OSVDB-\d+)', cwe_list.upper())
        return list(set(entries))
    return []

# --- CVSS Calculation ---
def calculate_from_vector(vector):
    try:
        return float(CVSS3(vector).scores()[0])
    except Exception:
        return None

# --- NVD Fetch with Cache ---
_cache = {}

def fetch_cvss_from_nvd(cve_id):
    if cve_id in _cache:
        return _cache[cve_id]

    url = f"https://services.nvd.nist.gov/rest/json/cve/2.0/{cve_id}"
    try:
        r = requests.get(url, timeout=5)
        if r.status_code == 200:
            data = r.json()
            metrics = data.get("vulnerabilities", [{}])[0].get("cve", {}).get("metrics", {})
            for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if version in metrics:
                    base = metrics[version][0]["cvssData"]
                    _cache[cve_id] = (base["baseScore"], base["vectorString"])
                    return base["baseScore"], base["vectorString"]
    except Exception:
        pass

    _cache[cve_id] = (None, None)
    return None, None

# --- Heuristic from CWE ---
def estimate_from_cwe(cwe_list):
    if not cwe_list:
        return None
    text = str(cwe_list).upper()
    mapping = {
        "79": 7.5, "89": 9.0, "120": 8.8, "121": 8.8, "200": 5.5,
        "918": 8.0, "434": 8.2, "352": 6.8, "125": 7.5, "400": 5.0
    }
    for key, val in mapping.items():
        if f"CWE-{key}" in text:
            return val
    return 6.0  # default medium if nothing matched

# --- MAIN PROCESSOR ---
def update_missing_cvss(batch_size=500):
    conn = psycopg2.connect(**DB_CONFIG)
    cur = conn.cursor()

    # Count total pending
    cur.execute("""
        SELECT COUNT(*) FROM "Storing-Threat-Data".cves
        WHERE (cvss_score IS NULL OR cvss_vector IS NULL)
          AND cwe_list IS NOT NULL;
    """)
    total = cur.fetchone()[0]
    print(f"🔍 Total rows needing CVSS: {total}")

    offset = 0
    updated_total = 0

    while True:
        cur.execute(f"""
            SELECT external_id, cvss_vector, cwe_list
            FROM "Storing-Threat-Data".cves
            WHERE (cvss_score IS NULL OR cvss_vector IS NULL)
              AND cwe_list IS NOT NULL
            ORDER BY external_id
            LIMIT {batch_size} OFFSET {offset};
        """)
        rows = cur.fetchall()
        if not rows:
            break

        print(f"\n🚀 Processing batch {offset // batch_size + 1} ({len(rows)} rows)")
        updates = []

        for external_id, vector, cwe_list in rows:
            score = None
            vector_val = vector

            # Step 1: Existing vector
            if vector_val:
                score = calculate_from_vector(vector_val)

            # Step 2: Try NVD
            if not score:
                ids = extract_ids(cwe_list)
                cve_ids = [x for x in ids if x.startswith("CVE-")]
                for cve in cve_ids:
                    s, v = fetch_cvss_from_nvd(cve)
                    if s:
                        score, vector_val = s, v
                        break

            # Step 3: Fallback heuristic
            if not score:
                score = estimate_from_cwe(cwe_list)

            if score:
                updates.append((score, vector_val, external_id))

        # Commit this batch
        if updates:
            execute_batch(cur, """
                UPDATE "Storing-Threat-Data".cves
                SET cvss_score = %s,
                    cvss_vector = COALESCE(cvss_vector, %s)
                WHERE external_id = %s;
            """, updates)
            conn.commit()
            updated_total += len(updates)
            print(f"✅ Updated {len(updates)} in this batch ({updated_total} total)")

        # Increment offset
        offset += batch_size

        # Sleep briefly between batches
        time.sleep(2)

    cur.close()
    conn.close()
    print(f"\n🎯 Completed: Total {updated_total} rows updated successfully.")

if __name__ == "__main__":
    update_missing_cvss(batch_size=500)
