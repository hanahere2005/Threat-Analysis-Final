import json
from datetime import datetime
from pymongo import MongoClient

# 1. Mongo connection
client = MongoClient("mongodb://localhost:27017")
db = client["cves2"]
collection = db["cves-data"]

# 2. Path to your JSONL file
file_path = r"E:\Threat-Intelligence-Project\Threat-Analysis-Final\NEW JSONS\PaloAlto_Data.jsonl"

def parse_products(product_field):
    """
    In your sample, product is a string: "['Prisma Browser']"
    This tries to convert that into a proper list ["Prisma Browser"].
    If it's already a list in some lines, it will just return it.
    """
    if product_field is None:
        return []

    # If it's already a list
    if isinstance(product_field, list):
        return product_field

    # If it's a string like "['Prisma Browser']"
    try:
        # Replace single quotes with double quotes and parse
        cleaned = product_field.replace("'", '"')
        parsed = json.loads(cleaned)
        if isinstance(parsed, list):
            return parsed
        return [str(parsed)]
    except Exception:
        # Fallback: just wrap original string in a list
        return [str(product_field)]

def parse_date(date_str):
    if not date_str:
        return None
    try:
        # "2025-11-12T17:00:00.000Z"
        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except Exception:
        return None

docs_to_insert = []

with open(file_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue

        raw = json.loads(line)

        # Map Palo Alto fields -> your schema-ish
        products = parse_products(raw.get("product"))
        vendor = raw.get("vendorProject")

        new_doc = {
            # external_id: use cveID if present, otherwise vulnerabilityName as fallback
            "external_id": raw.get("cveID") or raw.get("vulnerabilityName"),

            # Vendors & products
            "vendors": [vendor] if vendor else [],
            "products": products,

            # Titles & descriptions
            "title": raw.get("vulnerabilityName"),
            "description": raw.get("shortDescription"),

            # Dates
            "published_date": parse_date(raw.get("dateAdded")),
            "ingested_at": datetime.utcnow(),

            # CWE (both fields to keep it consistent with existing schema)
            "cwe_ids": raw.get("cwes") or [],
            "cwe_list": raw.get("cwes") or [],

            # CVSS
            "cvss_score": raw.get("cvss"),  # null now, can be filled later

            # Source info
            "source": "Palo Alto Networks",
            "source_name": "Palo Alto Prisma Browser Advisories",

            # Misc Palo Alto-specific fields under metadata
            "metadata": {
                "requiredAction": raw.get("requiredAction"),
                "notes": raw.get("notes"),
                "dueDate": raw.get("dueDate"),
                "knownRansomwareCampaignUse": raw.get("knownRansomwareCampaignUse"),
            }
        }

        docs_to_insert.append(new_doc)

# 3. Bulk insert
if docs_to_insert:
    result = collection.insert_many(docs_to_insert)
    print(f"Inserted {len(result.inserted_ids)} documents.")
else:
    print("No documents parsed.")
