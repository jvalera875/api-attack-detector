import ipaddress
import os

import requests
from dotenv import load_dotenv


load_dotenv()

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

def enrich_ip(ip_address: str | None) -> dict:
    if not ip_address:
        return {
            "available": False,
            "reason": "No source IP was provided",
        }
    
    try:
        parsed_ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return {
            "available": False,
            "reason": "Source IP is not valid",
        }
        
    if parsed_ip.is_private or parsed_ip.is_loopback:
        return {
            "available": False,
            "reason": "Private or loopback IP addresses are not enriched",
        }
        
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    if not api_key:
        return {
            "available": False,
            "reason": "ABUSEIPDB_API_KEY is not configured",
        }
     
    headers = {
    "Accept": "application/json",
    "Key": api_key,
    }   

    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
        "verbose": "",
    }


    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers=headers,
            params=params,
            timeout=5,
        )

        response.raise_for_status()
        data = response.json()["data"]
            
    except requests.RequestException as error:
        return {
            "available": False,
            "reason": f"AbuseIPDB request failed: {error}",
    
    
     }
    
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