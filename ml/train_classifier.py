import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib

df = pd.read_csv("data/final_dataset.csv")

X = df[[
    "packet_count",
    "avg_packet_size",
    "tcp_count",
    "udp_count",
    "unique_ips",
    "syn_count",
    "tcp_ratio",
    "syn_ratio",
    "packet_size_std",
    "avg_interarrival_time",
    "unique_ports"
]]

y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42
)

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nConfusion Matrix:\n")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:\n")
print(classification_report(y_test, predictions))

joblib.dump(model, "ml/threat_classifier.pkl")

print("\nClassifier trained and saved.")