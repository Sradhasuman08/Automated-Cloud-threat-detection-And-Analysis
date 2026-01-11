import boto3
import json
import gzip
import uuid
from io import BytesIO
from datetime import datetime
from config.aws_config import AWS_REGION, BUCKET_NAME, ALERT_BUCKET

# ------------------ CONFIGURATION ------------------

CLOUDTRAIL_PREFIX = "AWSLogs/"
TARGET_REGION = "ap-south-1"   # Set to None to scan all regions

THREAT_KEYWORDS = [
    "unauthorized", "failed", "denied", "attack", "root", "error"
]

# ------------------ AWS CLIENT ------------------

s3 = boto3.client("s3", region_name=AWS_REGION)

print("analyze_logs.py started")


# ------------------ HELPERS ------------------

def classify_severity(keywords):
    if any(k in keywords for k in ["attack", "root"]):
        return "High"
    if any(k in keywords for k in ["unauthorized", "failed", "denied"]):
        return "Medium"
    return "Low"


def upload_alert(alert):
    s3.put_object(
        Bucket=ALERT_BUCKET,
        Key=f"alerts/{alert['id']}.json",
        Body=json.dumps(alert, indent=2).encode("utf-8"),
        ContentType="application/json"
    )


# ------------------ MAIN ANALYSIS ------------------

def analyze_cloudtrail_logs():
    print("\nScanning CloudTrail logs for threats...\n")

    paginator = s3.get_paginator("list_objects_v2")
    page_iterator = paginator.paginate(
        Bucket=BUCKET_NAME,
        Prefix=CLOUDTRAIL_PREFIX
    )

    files_processed = 0
    alerts_generated = 0

    try:
        for page in page_iterator:
            for obj in page.get("Contents", []):
                key = obj["Key"]

                if not key.endswith(".gz"):
                    continue

                if TARGET_REGION and TARGET_REGION not in key:
                    continue

                files_processed += 1
                print(f"Processing file: {key}")

                try:
                    response = s3.get_object(Bucket=BUCKET_NAME, Key=key)
                    compressed = response["Body"].read()

                    with gzip.GzipFile(fileobj=BytesIO(compressed)) as gz:
                        data = json.loads(gz.read().decode("utf-8"))

                except Exception as e:
                    print(f"Skipped file due to read error: {e}")
                    continue

                for record in data.get("Records", []):
                    event = record.get("eventName", "ConsoleActivity")
                    source_ip = record.get("sourceIPAddress", "N/A")
                    event_source = record.get("eventSource", "aws.console")
                    user_agent = record.get("userAgent", "")

                    searchable = f"{event} {event_source} {source_ip} {user_agent}".lower()
                    detected = [k for k in THREAT_KEYWORDS if k in searchable]

                    if not detected:
                        continue

                    severity = classify_severity(detected)
                    alert_id = str(uuid.uuid4())

                    alert = {
                        "id": alert_id,
                        "event": event,
                        "source_ip": source_ip,
                        "event_source": event_source,
                        "detected_keywords": detected,
                        "severity": severity,
                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M")
                    }

                    upload_alert(alert)
                    alerts_generated += 1

                    print(
                        f"Alert detected | Severity: {severity} | "
                        f"Event: {event} | IP: {source_ip} | Keywords: {detected}"
                    )

    except KeyboardInterrupt:
        print("\nAnalysis stopped manually by user.")

    finally:
        print("\nAnalysis summary")
        print(f"Files processed: {files_processed}")
        print(f"Alerts generated: {alerts_generated}")
        print("Exiting analyze_logs.py\n")


# ------------------ ENTRY POINT ------------------

if __name__ == "__main__":
    analyze_cloudtrail_logs()
