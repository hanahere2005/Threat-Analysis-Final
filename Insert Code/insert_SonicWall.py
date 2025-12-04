import json
import re
from datetime import datetime
from pymongo import MongoClient

# MongoDB connection
client = MongoClient("mongodb://localhost:27017")
db = client["cves2"]
collection = db["cves-data"]

# SonicWall JSONL file
file_path = r"E:\Threat-Intelligence-Project\Threat-Analysis-Final\NEW JSONS\SonicWall_Data.jsonl"

def clean_html(text):
    if not isinstance(text, str):
        return text
    return re.sub("<.*?>", "", text).strip()

def clean_product(product):
    if not product:
        return []
    return [clean_html(product)]

def parse_date(date_str):
    if not date_str:
        return None
    try:
        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except:
        return None

docs_to_insert = []
external_ids_seen = set()

with open(file_path, "r", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue

        raw = json.loads(line)

        external_id = raw.get("cveID") or raw.get("vulnerabilityName")
        
        # prevent duplicates inside the JSONL file itself
        if external_id in external_ids_seen:
            continue
        external_ids_seen.add(external_id)

        new_doc = {
            "external_id": external_id,
            "vendors": ["SonicWall"],
            "products": clean_product(raw.get("product")),
            "title": clean_html(raw.get("vulnerabilityName")),
            "description": clean_html(raw.get("shortDescription")),
            "published_date": parse_date(raw.get("dateAdded")),
            "cwe_ids": raw.get("cwes") or [],
            "cwe_list": raw.get("cwes") or [],
            "cvss_score": raw.get("cvss"),

            "source": "SonicWall",
            "source_name": "SonicWall Security Advisory",
            
            "metadata": {
                "requiredAction": raw.get("requiredAction"),
                "dueDate": raw.get("dueDate"),
                "knownRansomwareCampaignUse": raw.get("knownRansomwareCampaignUse"),
                "notes": raw.get("notes")
            },

            "ingested_at": datetime.utcnow()
        }

        docs_to_insert.append(new_doc)

# Remove duplicates already in database before inserting
for doc in docs_to_insert[:]:
    if collection.count_documents({"external_id": doc["external_id"]}, limit=1) > 0:
        docs_to_insert.remove(doc)

if docs_to_insert:
    result = collection.insert_many(docs_to_insert)
    print(f"Inserted {len(result.inserted_ids)} SonicWall documents.")
else:
    print("No new SonicWall documents to insert.")
