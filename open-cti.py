import os
import requests
import json
import time

# Configuration
OPENCTI_URL = os.getenv("OPENCTI_URL", "https://your-opencti-instance.com/graphql")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN", "")
OUTPUT_FILE = "opencti_data.json"   # changed to .json
REQUEST_TIMEOUT = 30
SLEEP_BETWEEN = 1

def get_headers():
    return {
        "Authorization": f"Bearer {OPENCTI_TOKEN}",
        "Content-Type": "application/json"
    }

def fetch_data(query, variables=None):
    response = requests.post(
        OPENCTI_URL,
        headers=get_headers(),
        json={"query": query, "variables": variables},
        timeout=REQUEST_TIMEOUT
    )
    if response.status_code == 200:
        return response.json().get("data", {})
    else:
        print(f"[WARN] {response.status_code}: {response.text}")
        return {}

def write_data(data):
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)  # dump as JSON array
    print(f"[INFO] Written {len(data)} records to {OUTPUT_FILE}")

def main():
    query = """
    query {
      indicators(first: 10) {
        edges {
          node {
            id
            name
            description
            pattern
            created
          }
        }
      }
    }
    """
    data = fetch_data(query)
    if data:
        indicators = data.get("indicators", {}).get("edges", [])
        formatted_data = []

        for ind in indicators:
            node = ind["node"]
            formatted_data.append({
                "cveID": node["id"],
                "vendorProject": "Unknown",
                "product": "Unknown",
                "vulnerabilityName": node["name"],
                "dateAdded": node["created"],
                "shortDescription": node["description"],
                "requiredAction": "Review indicator details and apply appropriate defensive measures.",
                "dueDate": "",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": node["pattern"],
                "cwes": []
            })

        write_data(formatted_data)
    else:
        print("[INFO] No data fetched.")

if __name__ == "__main__":
    main()
