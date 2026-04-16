import pandas as pd
from sklearn.ensemble import IsolationForest

# Load dataset
df = pd.read_csv("traffic.csv")

# Convert protocol (text → number)
df["protocol"] = df["protocol"].map({
    "TCP": 1,
    "UDP": 2,
    "OTHER": 0
})

# Select features for AI model
features = df[["length", "protocol", "dst_port"]]

# Create model
model = IsolationForest(contamination=0.1)

# Train model
model.fit(features)

# Predict anomalies
df["anomaly"] = model.predict(features)

# Show results
print(df)