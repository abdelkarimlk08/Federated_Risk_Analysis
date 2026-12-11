from database import add_threat, get_threats

result = add_threat(
    "Model Poisoning",
    "Aggregation",
    4,
    5,
    "Robust Aggregation"
)

print("Insertion:", result)

threats = get_threats()

for threat in threats:
    print(threat)