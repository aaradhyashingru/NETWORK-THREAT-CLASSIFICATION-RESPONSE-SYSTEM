import os
import joblib
from sklearn.ensemble import RandomForestClassifier
from ml.dataset_loader import load_dataset
from ml.preprocessing import preprocess_data, scale_and_split, MODELS_DIR
from ml.evaluate_models import evaluate_model
import json

TARGET_CLASS = 'BRUTE_FORCE'
MODEL_FILENAME = 'brute_force_model.joblib'

def main():
    print(f"Loading dataset for {TARGET_CLASS}...")
    df = load_dataset()
    if df.empty:
        print("No data found. Exiting.")
        return
        
    X, y = preprocess_data(df)
    
    # Binary labels for specific model: 1 if TARGET_CLASS, else 0
    y_binary = (y == TARGET_CLASS).astype(int)
    
    X_train, X_test, y_train, y_test, scaler = scale_and_split(X, y_binary, save_scaler_name="scaler.joblib")
    
    print(f"Training RandomForestClassifier for {TARGET_CLASS}...")
    model = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    metrics = evaluate_model(TARGET_CLASS, y_test, y_pred)
    
    os.makedirs(MODELS_DIR, exist_ok=True)
    model_path = os.path.join(MODELS_DIR, MODEL_FILENAME)
    joblib.dump(model, model_path)
    print(f"Saved {MODEL_FILENAME}")
    
    metadata_path = os.path.join(MODELS_DIR, "model_metadata.json")
    meta = {}
    if os.path.exists(metadata_path):
        try:
            with open(metadata_path, "r") as f:
                meta = json.load(f)
        except:
            pass
            
    meta[TARGET_CLASS.lower()] = {
        "algorithm": "Random Forest",
        "target_class": TARGET_CLASS,
        "dataset": "CIC-IDS2017 + CIC-DDoS2019",
        "metrics": metrics
    }
    with open(metadata_path, "w") as f:
        json.dump(meta, f, indent=2)

if __name__ == '__main__':
    main()
