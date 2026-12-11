from database import get_threats
from risk_analysis import analyze_risks

threats = get_threats()

results = analyze_risks(threats)

print("\n===== RISK ANALYSIS RESULTS =====")

for threat in results:

    print("\nThreat:", threat["name"])
    print("Stage:", threat["stage"])
    print("Risk Score:", threat["risk_score"])
    print("Risk Level:", threat["risk_level"])
    print("Protection:", threat["protection"])