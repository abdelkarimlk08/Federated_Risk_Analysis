
def calculate_risk(likelihood, impact):
    return likelihood * impact

def classify_risk(score):

    if score <= 5:
        return "Low"

    elif score <= 12:
        return "Medium"

    else:
        return "High"

def analyze_risks(threats):

    analyzed_threats = []

    for threat in threats:

        score = calculate_risk(
            threat["likelihood"],
            threat["impact"]
        )

        result = threat.copy()

        result["risk_score"] = score
        result["risk_level"] = classify_risk(score)

        analyzed_threats.append(result)

    analyzed_threats.sort(
        key=lambda t: t["risk_score"],
        reverse=True
    )

    return analyzed_threats

def explain_protection(measure):

    explanations = {

        "Robust Aggregation":
        "Reduces the influence of malicious or abnormal client updates during model aggregation.",

        "Secure Aggregation":
        "Protects individual client updates so the server can aggregate them without inspecting each contribution.",

        "TLS Encryption":
        "Encrypts updates during transmission to protect them against interception and tampering.",

        "Differential Privacy":
        "Adds carefully calibrated noise to reduce the risk of revealing information about individual training data.",

        "Client Authentication":
        "Verifies the identity of participating clients before accepting their model updates.",

        "Anomaly Detection":
        "Identifies unusual or suspicious model updates before they are included in aggregation.",

        "Access Control":
        "Restricts access to authorized users and participants."
    }

    return explanations.get(
        measure,
        "This measure helps reduce the associated security risk. Its exact purpose depends on the selected protection mechanism."
    )