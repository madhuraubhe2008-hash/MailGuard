import os
import joblib
import pandas as pd

from url_features import extract_url_features

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

artifact = joblib.load(
    os.path.join(BASE_DIR, "url_model.pkl")
)

model = artifact["model"]
feature_columns = artifact["feature_columns"]

test_urls = [
    "https://www.google.com",
    "https://www.google.com/",
    "https://www.google.com/search",
    "https://www.google.com/?q=test",
    "https://www.google.com/?id=12345",
    "https://www.google.com/?zx=1792842494824",
    "https://www.google.com/search?q=cybersecurity",
    "https://www.google.com/login",
]

print("\n========== URL STRUCTURE EXPERIMENT ==========\n")

for url in test_urls:
    features = extract_url_features(url)

    X = pd.DataFrame(
        [features],
        columns=feature_columns
    )

    prediction = model.predict(X)[0]
    probabilities = model.predict_proba(X)[0]

    probability_by_label = dict(
        zip(model.classes_, probabilities)
    )

    print("URL:", url)
    print("Predicted label:", prediction)
    print(
        "Phishing-class probability:",
        f"{probability_by_label.get(0, 0) * 100:.2f}%"
    )
    print("-" * 60)
