import json
from collections import Counter
import matplotlib.pyplot as plt

with open("alerts.json") as f:
    alerts = json.load(f)

severities = [a["severity"] for a in alerts]
counts = Counter(severities)

plt.bar(counts.keys(), counts.values())
plt.title("Threat Severity Distribution")
plt.xlabel("Severity")
plt.ylabel("Count")
plt.show()
