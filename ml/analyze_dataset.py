import pandas as pd

df = pd.read_csv("data/final_dataset.csv")

print("\nDataset Overview:\n")
print(df.head())

print("\nClass Distribution:\n")
print(df["label"].value_counts())

print("\nFeature Statistics:\n")
print(df.groupby("label").mean())