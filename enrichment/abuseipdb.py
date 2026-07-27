import ipaddress
import os

import requests
from dotenv import load_dotenv


# Load environment variables from the .env file.
# This allows sensitive values such as API keys to remain
# outside of the source code.
load_dotenv()

# AbuseIPDB API endpoint used to retrieve IP reputation data.
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


# Queries AbuseIPDB for reputation information about a public IP address.
# Returns a consistent dictionary whether enrichment succeeds or fails.
def enrich_ip(ip_address: str | None) -> dict:

    # Skip enrichment if no source IP was provided.
    if not ip_address:
        return {
            "available": False,
            "reason": "No source IP was provided",
        }

    # Validate that the supplied value is a valid IP address.
    try:
        parsed_ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return {
            "available": False,
            "reason": "Source IP is not valid",
        }

    # AbuseIPDB only provides reputation data for public IP addresses.
    # Private and loopback addresses cannot be queried.
    if parsed_ip.is_private or parsed_ip.is_loopback:
        return {
            "available": False,
            "reason": "Private or loopback IP addresses are not enriched",
        }

    # Retrieve the API key from the environment.
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    # Stop if the API key is missing.
    if not api_key:
        return {
            "available": False,
            "reason": "ABUSEIPDB_API_KEY is not configured",
        }

    # HTTP headers required by the AbuseIPDB API.
    headers = {
        "Accept": "application/json",
        "Key": api_key,
    }

    # Query parameters sent with the request.
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
        "verbose": "",
    }

    try:
        # Query AbuseIPDB for IP reputation information.
        response = requests.get(
            ABUSEIPDB_URL,
            headers=headers,
            params=params,
            timeout=5,
        )

        # Raise an exception if the API returned an error.
        response.raise_for_status()

        # Extract only the data section of the JSON response.
        data = response.json()["data"]

    except requests.RequestException as error:
        return {
            "available": False,
            "reason": f"AbuseIPDB request failed: {error}",
        }

    # Return the enrichment data used by the API response.
    return {
        "available": True,
        "ipAddress": data.get("ipAddress"),
        "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
        "totalReports": data.get("totalReports", 0),
        "countryCode": data.get("countryCode"),
        "usageType": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "lastReportedAt": data.get("lastReportedAt"),
        "isTor": data.get("isTor", False),
    }