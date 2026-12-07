import joblib
import os

# Create models folder if not exists
os.makedirs("models", exist_ok=True)

# Load trained model
model = joblib.load("models/trained_model.pkl")

# Save model again (for confirmation / backup)
joblib.dump(model, "models/keylogger_detector_model.pkl")

print("✅ Model saved successfully as keylogger_detector_model.pkl")
