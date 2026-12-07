import joblib

model = joblib.load("models/keylogger_detector_model.pkl")

def predict_behavior(df):
    preds = model.predict(df)
    return preds
