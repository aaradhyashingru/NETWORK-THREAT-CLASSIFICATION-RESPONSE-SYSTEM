import os
import json
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from ml.dataset_loader import load_dataset
from ml.preprocessing import preprocess_data, scale_and_split, MODELS_DIR

# The one multiclass model file
MODEL_FILE = os.path.join(MODELS_DIR, "multiclass_model.joblib")
SCALER_FILE = os.path.join(MODELS_DIR, "multiclass_scaler.joblib")
METADATA_FILE = os.path.join(MODELS_DIR, "model_metadata.json")

def train_and_evaluate():
    # 1. Load the multiclass data (load_dataset loads all CSVs in datasets/CSE-CIC-IDS2018)
    print("Loading datasets...")
    df = load_dataset()
    
    if df.empty:
        print("No data found. Aborting.")
        return

    # 2. Preprocess (map all labels to unified 6 classes: NORMAL, DDOS, BRUTE_FORCE, SYN_FLOOD, ICMP_FLOOD, PORT_SCAN)
    # The dataset_loader already created Mapped_Label
    X, y = preprocess_data(df, target_column='Mapped_Label')
    
    # Check what classes we ended up with
    classes = y.unique()
    print(f"Training on classes: {classes}")
    
    # 3. Scale and split
    X_train, X_test, y_train, y_test, scaler = scale_and_split(X, y)
    
    # 4. Train Multiclass Random Forest
    print("Training Multiclass Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1, class_weight='balanced')
    model.fit(X_train, y_train)
    
    # 5. Evaluate
    print("Evaluating...")
    y_pred = model.predict(X_test)
    
    # Calculate global metrics
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average='weighted', zero_division=0)
    rec = recall_score(y_test, y_pred, average='weighted', zero_division=0)
    f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=model.classes_).tolist()
    
    print(f"Accuracy: {acc:.4f} | Precision: {prec:.4f} | Recall: {rec:.4f} | F1: {f1:.4f}")
    
    # 6. Save model and scaler
    joblib.dump(model, MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    print(f"Saved to {MODEL_FILE} and {SCALER_FILE}")
    
    # 7. Write metadata
    metadata = {}
    if os.path.exists(METADATA_FILE):
        with open(METADATA_FILE, "r") as f:
            try:
                metadata = json.load(f)
            except:
                pass

    metadata["multiclass"] = {
        "algorithm": "Random Forest",
        "target_class": "MULTICLASS_ALL",
        "dataset": "CSE-CIC-IDS2018",
        "metrics": {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "confusion_matrix": cm,
            "classes": model.classes_.tolist()
        }
    }
    
    with open(METADATA_FILE, "w") as f:
        json.dump(metadata, f, indent=2)

if __name__ == "__main__":
    train_and_evaluate()
