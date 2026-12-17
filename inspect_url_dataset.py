import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "data", "CEAS_08.csv"
)

df = pd.read_csv(DATASET_PATH)

print("Dataset shape:", df.shape)

print("\nLabel distribution:")
print(df["Label"].value_counts(dropna=False))

for label in sorted(df["Label"].dropna().unique()):
    print(f"\nExamples for label {label}:")

    sample = df.loc[
        df["Label"] == label, "URL"
    ].sample(
        n=min(20, (df["Label"] == label).sum()),
        random_state=42
    )

    print(sample.to_string(index=False))