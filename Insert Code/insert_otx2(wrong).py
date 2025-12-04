import psycopg2
from pymongo import MongoClient
import datetime
from decimal import Decimal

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
# MongoDB Configuration
# =======================
MONGO_URI = "mongodb://localhost:27017/"
MONGO_DB = "cves2"
MONGO_COLLECTION = "cves-data"

BATCH_SIZE = 5000  # you can reduce this for testing


def convert_value(value):
    """Convert PostgreSQL types into Mongo-friendly ones."""
    if isinstance(value, datetime.datetime):
        return value
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return value
    if isinstance(value, Decimal):
        return float(value)
    return value


def migrate():
    print("🚀 Starting migration script...", flush=True)

    # Connect to PostgreSQL
    try:
        pg_conn = psycopg2.connect(**DB_CONFIG)
        print("🔗 Connected to PostgreSQL", flush=True)
    except Exception as e:
        print("❌ PostgreSQL connection failed:", e, flush=True)
        return

    pg_cursor = pg_conn.cursor(name="cve_stream")  # server-side cursor
    pg_cursor.itersize = BATCH_SIZE

    # Connect to MongoDB
    try:
        mongo_client = MongoClient(MONGO_URI)
        mongo_collection = mongo_client[MONGO_DB][MONGO_COLLECTION]
        print(f"🔗 Connected to MongoDB '{MONGO_DB}', collection '{MONGO_COLLECTION}'", flush=True)
    except Exception as e:
        print("❌ MongoDB connection failed:", e, flush=True)
        return

    # Fixed SQL query with quotes for hyphenated schema
    schema = 'Storing-Threat-Data'
    table = 'cves'
    SQL = f'SELECT * FROM "{schema}"."{table}" LIMIT 10;'  # fetch 10 rows for testing
    print("📥 Running SQL:", SQL, flush=True)

    try:
        pg_cursor.execute(SQL)
    except Exception as e:
        print("❌ SQL execution failed:", e, flush=True)
        return

    if pg_cursor.description is None:
        print("❌ Query returned no metadata. Table may not exist or is empty.", flush=True)
        return

    colnames = [desc[0] for desc in pg_cursor.description]
    print("Columns detected:", colnames, flush=True)

    rows = pg_cursor.fetchall()
    print(f"Fetched {len(rows)} rows from PostgreSQL", flush=True)

    docs = [{colnames[i]: convert_value(row[i]) for i in range(len(colnames))} for row in rows]

    if docs:
        try:
            mongo_collection.insert_many(docs)
            print(f"🔥 Inserted {len(docs)} documents into MongoDB", flush=True)
        except Exception as e:
            print("❌ MongoDB insert failed:", e, flush=True)
    else:
        print("⚠️ No rows to insert", flush=True)

    print("🎉 Migration test batch completed!", flush=True)


if __name__ == "__main__":
    migrate()
