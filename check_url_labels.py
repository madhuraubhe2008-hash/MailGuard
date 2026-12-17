import os
import joblib

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR, "url_model.pkl"
)

artifact = joblib.load(MODEL_PATH)

print("Model classes:", artifact["model"].classes_)
print("Saved labels:", artifact["labels"])
print("Label counts:", artifact["label_counts"])
print("Feature columns:", artifact["feature_columns"])