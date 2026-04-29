import requests
import base64

class VTScanner:
    def __init__(self, api_key):
        if not api_key:
            raise ValueError("VirusTotal API key is missing")

        self.api_key = api_key
        self.headers = {
            "x-apikey": self.api_key,
            "accept": "application/json"
        }

    def scan_url(self, url: str):
        try:
            # Step 1: Submit URL for analysis (important for fresh scans)
            submit_url = "https://www.virustotal.com/api/v3/urls"
            requests.post(submit_url, headers=self.headers, data={"url": url})

            # Step 2: Encode URL
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

            # Step 3: Get report
            response = requests.get(endpoint, headers=self.headers)

            if response.status_code != 200:
                return {
                    "error": "Failed to fetch report",
                    "status_code": response.status_code,
                    "details": response.text
                }

            data = response.json().get("data", {})
            attr = data.get("attributes", {})
            stats = attr.get("last_analysis_stats", {})

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            total = sum(stats.values()) or 1

            # ==============================
            # HIGH-LEVEL SECURITY LOGIC
            # ==============================

            if malicious >= 1:
                risk_level = " HIGH RISK - MALICIOUS DETECTED"
                trust_score = 5

            elif suspicious >= 3:
                risk_level = "HIGH RISK - SUSPICIOUS ACTIVITY"
                trust_score = 20

            elif suspicious >= 1:
                risk_level = "MEDIUM RISK"
                trust_score = 50

            else:
                risk_level = "SAFE"
                trust_score = 90

            return {
                "url": url,
                "trust_score": trust_score,
                "risk_level": risk_level,
                "stats": stats,

                # raw data
                "vendors": attr.get("last_analysis_results", {}),
                "categories": attr.get("categories", {}),

                # http info
                "http_details": {
                    "status_code": attr.get("last_http_response_code"),
                    "server": attr.get("last_http_response_headers", {}).get("Server", "N/A"),
                    "content_type": attr.get("last_http_response_headers", {}).get("Content-Type", "N/A"),
                },

                # metadata
                "metadata": {
                    "reputation": attr.get("reputation", 0),
                    "tags": attr.get("tags", []),
                    "last_scan": attr.get("last_analysis_date"),
                }
            }

        except Exception as e:
            return {
                "error": str(e)
            }