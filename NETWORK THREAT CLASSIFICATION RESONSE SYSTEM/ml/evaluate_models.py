import json
import os
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

REPORTS_DIR = "reports/model_evaluation"

def evaluate_model(model_name, y_true, y_pred):
    """Calculates metrics for a model and saves them."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    
    # Simple binary evaluation assuming the positive class is the attack, 
    # except for NORMAL model where positive might be normal.
    # To keep it generic, we calculate weighted metrics or just use pos_label where applicable.
    # We will assume generic classification for now.
    
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, average='weighted', zero_division=0)
    rec = recall_score(y_true, y_pred, average='weighted', zero_division=0)
    f1 = f1_score(y_true, y_pred, average='weighted', zero_division=0)
    cm = confusion_matrix(y_true, y_pred).tolist()
    
    metrics = {
        "accuracy": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1": float(f1),
        "confusion_matrix": cm
    }
    
    report_path = os.path.join(REPORTS_DIR, f"{model_name}_report.json")
    with open(report_path, "w") as f:
        json.dump(metrics, f, indent=2)
        
    print(f"\n--- {model_name} Evaluation ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    
    return metrics
