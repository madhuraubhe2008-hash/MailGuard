import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# ==========================================
# 1. DEFINE FILE PATHS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_PATH = os.path.join(
    BASE_DIR, "data", "email_dataset.csv"
)

MODEL_PATH = os.path.join(
    BASE_DIR, "email_model.pkl"
)

# ==========================================
# 2. LOAD DATASET
# ==========================================

print("Loading email dataset...")

df = pd.read_csv(DATA_PATH, low_memory=False)

print("Dataset loaded successfully!")
print("Original dataset shape:", df.shape)

# ==========================================
# 3. CLEAN DATASET
# ==========================================

# Keep only the columns required for training
df = df[["Email Text", "Email Type"]].copy()

# Remove records with missing values
df = df.dropna(subset=["Email Text", "Email Type"])

# Clean email text and labels
df["Email Text"] = df["Email Text"].astype(str).str.strip()
df["Email Type"] = df["Email Type"].astype(str).str.strip().str.lower()

# Remove empty records
df = df[
    (df["Email Text"] != "") &
    (df["Email Type"] != "")
].copy()

# Remove duplicate records
df = df.drop_duplicates(subset=["Email Text", "Email Type"])

print("\nCleaned dataset shape:", df.shape)

# ==========================================
# 4. CONVERT LABELS
# ==========================================

label_mapping = {
    "safe email": 0,
    "phishing email": 1
}

df["target"] = df["Email Type"].map(label_mapping)

# Check for unexpected labels
if df["target"].isna().any():
    unknown_labels = df.loc[
        df["target"].isna(), "Email Type"
    ].unique()

    raise ValueError(
        f"Unexpected labels found: {unknown_labels}"
    )

df["target"] = df["target"].astype(int)

print("\nEmail class distribution:")
print(
    df["target"].value_counts().rename(
        index={
            0: "Safe Email",
            1: "Phishing Email"
        }
    )
)

# ==========================================
# 5. PREPARE FEATURES AND TARGET
# ==========================================

X = df["Email Text"]
y = df["target"]

if y.nunique() != 2 or y.value_counts().min() < 2:
    raise ValueError(
        "Both email classes must have at least two records."
    )

# ==========================================
# 6. SPLIT DATASET
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# ==========================================
# 7. CREATE MACHINE LEARNING PIPELINE
# ==========================================

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            max_features=30000,
            ngram_range=(1, 2),
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42
        )
    )
])

# ==========================================
# 8. TRAIN MODEL
# ==========================================

print("\nTraining email phishing detection model...")

model.fit(X_train, y_train)

print("Model training completed successfully!")

# ==========================================
# 9. EVALUATE MODEL
# ==========================================

y_pred = model.predict(X_test)

print("\n========== MODEL EVALUATION ==========")

print(
    f"Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%"
)

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["Safe Email", "Phishing Email"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(
    confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1]
    )
)

# ==========================================
# 10. SAVE TRAINED MODEL
# ==========================================

joblib.dump(model, MODEL_PATH)

print("\n======================================")
print("EMAIL MODEL SAVED SUCCESSFULLY!")
print("======================================")

print("Saved model location:", MODEL_PATH)

# ==========================================
# 11. TEST A SAMPLE EMAIL
# ==========================================

sample_email = [
    "URGENT! Your account has been suspended. "
    "Click here immediately to verify your password."
]

prediction = model.predict(sample_email)[0]

probabilities = model.predict_proba(sample_email)[0]

phishing_index = list(
    model.named_steps["classifier"].classes_
).index(1)

phishing_probability = probabilities[phishing_index]

print("\n========== SAMPLE EMAIL PREDICTION ==========")

if prediction == 1:
    print("Prediction: Phishing Email")
else:
    print("Prediction: Safe Email")

print(
    f"Estimated phishing probability: "
    f"{phishing_probability * 100:.2f}%"
)
