import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# -----------------------------
# STEP 1: Load merged dataset
# -----------------------------

df = pd.read_csv("data/windows-malwares/final_merged_dataset.csv")

print("Dataset loaded!")
print("Shape:", df.shape)

# -----------------------------
# STEP 2: Convert multi-class to binary
# 0 -> Benign
# 1-6 -> Malware / Keylogger
# -----------------------------

df["Type"] = df["Type"].apply(lambda x: 0 if x == 0 else 1)

print("\nBinary class distribution:")
print(df["Type"].value_counts())

# -----------------------------
# STEP 3: Split features & labels
# -----------------------------

X = df.drop(columns=["Type"])
y = df["Type"]

# -----------------------------
# STEP 4: Train-test split
# -----------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# -----------------------------
# STEP 5: Train Random Forest
# -----------------------------

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    n_jobs=-1,
    random_state=42
)

print("\nTraining model...")
model.fit(X_train, y_train)

# -----------------------------
# STEP 6: Evaluate model
# -----------------------------

y_pred = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# -----------------------------
# STEP 7: Save model
# -----------------------------

joblib.dump(model, "models/keylogger_detector_merged_model.pkl")
print("\n✅ Model saved as models/keylogger_detector_merged_model.pkl")
