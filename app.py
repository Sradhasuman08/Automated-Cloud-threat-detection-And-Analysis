from flask import Flask, render_template
import boto3
import json
from datetime import datetime
from config.aws_config import AWS_REGION, ALERT_BUCKET

app = Flask(__name__)

s3 = boto3.client("s3", region_name=AWS_REGION)


# ------------------ Helpers ------------------

def classify_severity(keywords):
    if not keywords:
        return "Low"

    keywords = [k.lower() for k in keywords]

    if any(k in keywords for k in ["attack", "root", "bruteforce"]):
        return "High"
    if any(k in keywords for k in ["unauthorized", "failed", "denied"]):
        return "Medium"
    return "Low"


def human_time(ts):
    if not ts:
        return "recently"

    formats = [
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ"
    ]

    for fmt in formats:
        try:
            t = datetime.strptime(ts, fmt)
            delta = datetime.now() - t
            mins = int(delta.total_seconds() // 60)

            if mins < 60:
                return f"{mins} min ago"
            hrs = mins // 60
            return f"{hrs} hr ago"
        except:
            continue

    return "recently"


# ------------------ Routes ------------------

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/alerts")
def alerts():
    alerts_list = []

    try:
        response = s3.list_objects_v2(Bucket=ALERT_BUCKET, Prefix="alerts/")

        if "Contents" in response:
            for obj in response["Contents"]:
                if not obj["Key"].endswith(".json"):
                    continue

                data = s3.get_object(
                    Bucket=ALERT_BUCKET,
                    Key=obj["Key"]
                )["Body"].read().decode("utf-8")

                alert = json.loads(data)

                # Normalize fields
                alert["event"] = (
                    alert.get("event")
                    or alert.get("EventName")
                    or "Console Activity"
                )

                alert["source_ip"] = (
                    alert.get("source_ip")
                    or alert.get("ip")
                    or alert.get("sourceIPAddress")
                    or "N/A"
                )

                alert["event_source"] = (
                    alert.get("event_source")
                    or alert.get("eventSource")
                    or "AWS Console"
                )

                keywords = alert.get("detected_keywords", [])
                severity = classify_severity(keywords)

                alert["severity"] = severity
                alert["detected_keywords"] = keywords
                alert["time_ago"] = human_time(
                    alert.get("timestamp") or alert.get("eventTime")
                )

                if severity == "High":
                    alert["reason"] = "High-risk activity indicating possible compromise"
                elif severity == "Medium":
                    alert["reason"] = "Repeated failed or unauthorized access attempts"
                else:
                    alert["reason"] = "Low-risk anomalous activity observed"

                alerts_list.append(alert)

    except Exception as e:
        print("S3 Error:", e)

    total = len(alerts_list)
    high = sum(1 for a in alerts_list if a["severity"] == "High")
    medium = sum(1 for a in alerts_list if a["severity"] == "Medium")
    low = sum(1 for a in alerts_list if a["severity"] == "Low")

    alerts_list.sort(
        key=lambda x: {"High": 0, "Medium": 1, "Low": 2}[x["severity"]]
    )

    return render_template(
        "alerts.html",
        alerts=alerts_list,
        total=total,
        high=high,
        medium=medium,
        low=low
    )


if __name__ == "__main__":
    app.run(debug=True)
