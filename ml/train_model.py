import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

df = pd.read_csv("data/aggregated_features_2.csv")

X = df[[
    "packet_count",
    "avg_packet_size",
    "tcp_count",
    "udp_count",
    "unique_ips",
    "syn_count"
]]

model = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42
)

model.fit(X)

predictions = model.predict(X)

df["anomaly"] = predictions

print(df.head())

joblib.dump(model, "ml/anomaly_detector.pkl")

df.to_csv("data/analyzed_traffic_2.csv", index=False)

print("\nModel trained and saved.")