import psycopg2
from psycopg2.extras import RealDictCursor
from cvss import CVSS3
import traceback

# Database Configuration
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "Threat-Intelligence-Database-Schema",
    "user": "postgres",
    "password": "root@123"
}

def calculate_cvss_score(vector):
    """Calculate CVSS base score from a CVSS v3.x vector string."""
    try:
        cvss = CVSS3(vector)
        base_score = cvss.scores()[0]  # returns tuple: (base, temporal, environmental)
        return round(base_score, 1)
    except Exception:
        return None

def update_cvss_scores():
    """Fetch rows with cvss_vector but no cvss_score, compute and update."""
    conn = psycopg2.connect(**DB_CONFIG)
    cursor = conn.cursor(cursor_factory=RealDictCursor)

    print("🔍 Fetching rows with CVSS vectors but missing scores...")

    cursor.execute("""
        SELECT external_id, cvss_vector
        FROM "Storing-Threat-Data".cves
        WHERE cvss_score IS NULL
        AND cvss_vector IS NOT NULL;
    """)
    rows = cursor.fetchall()

    print(f"🧩 Found {len(rows)} entries to process.")

    for row in rows:
        vector = row['cvss_vector']
        ext_id = row['external_id']
        score = calculate_cvss_score(vector)

        if score is not None:
            try:
                cursor.execute("""
                    UPDATE "Storing-Threat-Data".cves
                    SET cvss_score = %s
                    WHERE external_id = %s;
                """, (score, ext_id))
                print(f"✅ Updated {ext_id} → CVSS Score: {score}")
            except Exception:
                print(f"⚠️ Failed to update {ext_id}")
                print(traceback.format_exc())

    conn.commit()
    cursor.close()
    conn.close()
    print("✅ All CVSS scores updated successfully!")

if __name__ == "__main__":
    update_cvss_scores()
