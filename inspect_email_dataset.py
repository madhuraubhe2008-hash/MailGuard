import os
import pandas as pd

# Get the project directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Dataset location
DATA_PATH = os.path.join(
    BASE_DIR,
    "data",
    "email_dataset.csv"
)

# Check whether the dataset exists
if not os.path.exists(DATA_PATH):
    print("Dataset not found!")
    print("Expected location:", DATA_PATH)

else:
    print("Dataset found successfully!")

    # Load the dataset
    df = pd.read_csv(DATA_PATH, low_memory=False)

    print("\nDataset Shape:")
    print(df.shape)

    print("\nColumn Names:")
    print(df.columns.tolist())

    print("\nFirst 5 Records:")
    print(df.head())

    print("\nMissing Values:")
    print(df.isnull().sum())

    print("\nEmail Type Distribution:")
    if "Email Type" in df.columns:
        print(df["Email Type"].value_counts())
    else:
        print("Email Type column not found.")
