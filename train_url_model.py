import os
import ipaddress
import joblib
import pandas as pd

from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# ==================================================
# 1. CONFIGURATION
# ==================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "data", "CEAS_08.csv"
)

MODEL_PATH = os.path.join(
    BASE_DIR, "url_model.pkl"
)

# Dataset label mapping from the repository documentation.
# 0 = Phishing URL
# 1 = Legitimate URL

URL_LABEL_MAPPING = {
    0: "Phishing URL",
    1: "Legitimate URL"
}


# ==================================================
# 2. URL FEATURE EXTRACTION
# ==================================================

def extract_url_features(url):

    url = str(url).strip()

    # Handle empty input
    if not url:
        raise ValueError("URL cannot be empty.")

    # Add a scheme when the user provides a URL without one.
    # This allows urlparse to identify the hostname correctly.
    parse_url = url

    if "://" not in parse_url:
        parse_url = "http://" + parse_url

    parsed = urlparse(parse_url)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # Normalize the root path.
    # https://example.com and https://example.com/
    # will use the same normalized URL for feature extraction.
    normalized_url = parse_url

    if (
        path == "/"
        and not parsed.query
        and not parsed.fragment
    ):
        normalized_url = parse_url.rstrip("/")
        parsed = urlparse(normalized_url)
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""

    lower_url = normalized_url.lower()

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # Suspicious words are indicators, not proof of phishing.
    suspicious_words = [
        "login",
        "verify",
        "update",
        "secure",
        "account",
        "password",
        "signin",
        "confirm",
        "banking",
        "wallet",
        "authenticate"
    ]

    # Count subdomains.
    hostname_parts = hostname.split(".")

    subdomain_count = max(
        0,
        len(hostname_parts) - 2
    )

    # Safely check whether a port is present.
    try:
        has_port = int(
            parsed.port is not None
        )
    except ValueError:
        has_port = 0

    # Extract the same 20 features used by the model.
    features = {
        "url_length": len(normalized_url),

        "hostname_length": len(hostname),

        "path_length": len(path),

        "dot_count": normalized_url.count("."),

        "hyphen_count": normalized_url.count("-"),

        "at_count": normalized_url.count("@"),

        "question_count": normalized_url.count("?"),

        "equal_count": normalized_url.count("="),

        "ampersand_count": normalized_url.count("&"),

        "slash_count": normalized_url.count("/"),

        "digit_count": sum(
            character.isdigit()
            for character in normalized_url
        ),

        "https": int(
            parsed.scheme.lower() == "https"
        ),

        "has_ip_address": has_ip,

        "subdomain_count": subdomain_count,

        "suspicious_word_count": sum(
            word in lower_url
            for word in suspicious_words
        ),

        "has_port": has_port,

        "double_slash_in_path": int(
            "//" in path
        ),

        "percent_count": normalized_url.count("%"),

        "underscore_count": normalized_url.count("_"),

        "hostname_digit_count": sum(
            character.isdigit()
            for character in hostname
        )
    }

    return features


# ==================================================
# 3. LOAD AND VALIDATE DATASET
# ==================================================

print("Loading URL dataset...")

if not os.path.exists(DATASET_PATH):
    raise FileNotFoundError(
        f"Dataset not found: {DATASET_PATH}\n"
        "Check the CSV filename inside the data folder."
    )

df = pd.read_csv(DATASET_PATH)

required_columns = {"URL", "Label"}

if not required_columns.issubset(df.columns):
    raise ValueError(
        "Dataset must contain URL and Label columns. "
        f"Found: {df.columns.tolist()}"
    )

df = df[["URL", "Label"]].copy()

df["URL"] = (
    df["URL"]
    .astype("string")
    .str.strip()
)

df = df.dropna(
    subset=["URL", "Label"]
)

df = df[df["URL"] != ""]

df = df.drop_duplicates(
    subset=["URL"]
)

# Ensure the target labels are numeric.
df["Label"] = pd.to_numeric(
    df["Label"],
    errors="coerce"
)

df = df.dropna(
    subset=["Label"]
)

df["Label"] = df["Label"].astype(int)

# Stop if labels differ from the expected mapping.
actual_labels = set(df["Label"].unique())
expected_labels = set(URL_LABEL_MAPPING.keys())

if actual_labels != expected_labels:
    raise ValueError(
        "Unexpected dataset labels. "
        f"Expected {expected_labels}, found {actual_labels}."
    )

print("Dataset shape:", df.shape)

print("\nLabel distribution:")
print(df["Label"].value_counts().sort_index())

for label, count in df["Label"].value_counts().items():
    print(
        f"{URL_LABEL_MAPPING[label]}: {count}"
    )


# ==================================================
# 4. EXTRACT FEATURES
# ==================================================

print("\nExtracting URL features...")

feature_records = []

for url in df["URL"]:
    try:
        feature_records.append(
            extract_url_features(url)
        )
    except (ValueError, TypeError):
        feature_records.append(None)

valid_rows = [
    index
    for index, record in enumerate(feature_records)
    if record is not None
]

df = df.iloc[valid_rows].reset_index(drop=True)

X = pd.DataFrame(
    [
        feature_records[index]
        for index in valid_rows
    ]
)

y = df["Label"]

print("Feature extraction completed.")
print("Number of features:", X.shape[1])

print("\nFeature columns:")
print(X.columns.tolist())


# ==================================================
# 5. SPLIT DATA
# ==================================================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))


# ==================================================
# 6. TRAIN RANDOM FOREST
# ==================================================

print("\nTraining URL detection model...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    min_samples_split=5,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

model.fit(
    X_train,
    y_train
)

print("Model training completed!")


# ==================================================
# 7. EVALUATE MODEL
# ==================================================

predictions = model.predict(X_test)

print("\n========== URL MODEL EVALUATION ==========")

accuracy = accuracy_score(
    y_test,
    predictions
)

print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=[
            "Phishing URL",
            "Legitimate URL"
        ],
        zero_division=0
    )
)

print("Confusion Matrix:")
print(
    confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )
)


# ==================================================
# 8. DISPLAY FEATURE IMPORTANCE
# ==================================================

print("\n========== TOP 10 FEATURE IMPORTANCES ==========")

importance = pd.Series(
    model.feature_importances_,
    index=X.columns
).sort_values(
    ascending=False
)

print(
    importance.head(10).to_string()
)


# ==================================================
# 9. SAVE MODEL AND METADATA
# ==================================================

artifact = {
    "model": model,
    "feature_columns": X.columns.tolist(),
    "labels": sorted(y.unique().tolist()),
    "label_mapping": URL_LABEL_MAPPING,
    "label_counts": {
        int(label): int(count)
        for label, count in y.value_counts().items()
    }
}

joblib.dump(
    artifact,
    MODEL_PATH
)

print("\n==========================================")
print("URL MODEL SAVED SUCCESSFULLY!")
print("Model location:", MODEL_PATH)
print("==========================================")


# ==================================================
# 10. SAMPLE URL PREDICTIONS
# ==================================================

sample_urls = [
    "https://www.google.com",
    "https://www.google.com/",
    "https://www.google.com/?q=test",
    "https://www.microsoft.com",
    "https://example.com/login"
]

print("\n========== SAMPLE URL PREDICTIONS ==========")

for sample_url in sample_urls:

    sample_features = pd.DataFrame(
        [extract_url_features(sample_url)],
        columns=X.columns
    )

    predicted_label = int(
        model.predict(sample_features)[0]
    )

    probabilities = model.predict_proba(
        sample_features
    )[0]

    probability_by_label = dict(
        zip(
            model.classes_,
            probabilities
        )
    )

    phishing_probability = (
        probability_by_label.get(0, 0.0) * 100
    )

    print("\nURL:", sample_url)

    print(
        "Prediction:",
        URL_LABEL_MAPPING[predicted_label]
    )

    print(
        f"Estimated phishing-class probability: "
        f"{phishing_probability:.2f}%"
    )

print(
    "\nNote: Predictions are estimates, not proof "
    "that a URL is malicious or safe."
)