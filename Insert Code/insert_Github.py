import json
from datetime import datetime
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017")
db = client["cves2"]
collection = db["cves-data"]

file_path = r"E:\Threat-Intelligence-Project\Threat-Analysis-Final\NEW JSONS\GitHub_data.jsonl"

def parse_date(date_str):
    if not date_str:
        return None
    try:
        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except:
        return None

# ⭐ Load all existing external_id values ONCE
existing_ids = set(doc["external_id"] for doc in collection.find({}, {"external_id": 1}))

docs_to_insert = []
seen_inside_file = set()

with open(file_path, "r", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        
        raw = json.loads(line)

        external_id = raw.get("cveID") or raw.get("vulnerabilityName")

        # Skip duplicates inside the file
        if external_id in seen_inside_file:
            continue
        seen_inside_file.add(external_id)

        # Skip duplicates already in DB
        if external_id in existing_ids:
            continue

        new_doc = {
            "external_id": external_id,
            "vendors": [raw.get("vendorProject")] if raw.get("vendorProject") else [],
            "products": [raw.get("product")] if raw.get("product") else [],
            "title": raw.get("vulnerabilityName"),
            "description": raw.get("shortDescription"),
            "published_date": parse_date(raw.get("dateAdded")),
            "cwe_ids": raw.get("cwes") or [],
            "cwe_list": raw.get("cwes") or [],
            "cvss_score": raw.get("cvss"),
            "source": "GitHub Advisory",
            "source_name": "GitHub Security Advisories",
            "metadata": {
                "requiredAction": raw.get("requiredAction"),
                "dueDate": raw.get("dueDate"),
                "knownRansomwareCampaignUse": raw.get("knownRansomwareCampaignUse"),
                "notes": raw.get("notes")
            },
            "ingested_at": datetime.utcnow()
        }

        docs_to_insert.append(new_doc)

if docs_to_insert:
    result = collection.insert_many(docs_to_insert)
    print(f"Inserted {len(result.inserted_ids)} GitHub advisory documents.")
else:
    print("No new GitHub advisory documents to insert (all duplicates).")
