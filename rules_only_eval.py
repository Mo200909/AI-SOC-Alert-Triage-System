# RULES-ONLY EVALUATION: scores the frozen rules engine against any alerts file, no Ollama needed.
# Usage: python rules_only_eval.py heldout_alerts.json
import json
import sys

from rules_engine import SecurityRulesEngine


# LOAD: read the alerts file named on the command line (default alerts.json)
path = sys.argv[1] if len(sys.argv) > 1 else "alerts.json"
with open(path, "r") as f:
    alerts = json.load(f)

# SCORE: run each alert through the rules and compare all three fields to the expected labels
engine = SecurityRulesEngine()
counts = {"classification": 0, "severity": 0, "technique": 0, "all": 0}
for a in alerts:
    r = engine.analyze(a["alert_text"])
    exp = a["expected"]
    hits = {
        "classification": r.classification == exp["classification"],
        "severity": r.severity == exp["severity"],
        "technique": r.technique == exp["technique"],
    }
    for k, v in hits.items():
        counts[k] += v
    counts["all"] += all(hits.values())
    mark = "OK  " if all(hits.values()) else "MISS"
    print(f"{mark} {a['id']}: got {r.classification}/{r.severity}/{r.technique} "
          f"expected {exp['classification']}/{exp['severity']}/{exp['technique']}")

# REPORT: totals out of the number of alerts
n = len(alerts)
print(f"\n{path}: classification {counts['classification']}/{n}, severity {counts['severity']}/{n}, "
      f"technique {counts['technique']}/{n}, all three {counts['all']}/{n}")
