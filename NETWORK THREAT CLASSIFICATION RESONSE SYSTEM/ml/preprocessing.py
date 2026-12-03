import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib
import os

from ml.feature_schema import FEATURE_ORDER

MODELS_DIR = "ml/models"

def preprocess_data(df, target_column='Mapped_Label'):
    """Cleans the dataframe, removes NaNs and Infs, and aligns columns."""
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()
    
    # Ensure all required features are present, set missing to 0
    for feature in FEATURE_ORDER:
        if feature not in df.columns:
            df[feature] = 0.0
            
    # X and y
    X = df[FEATURE_ORDER]
    y = df[target_column]
    
    return X, y

def scale_and_split(X, y, test_size=0.2, random_state=42, save_scaler_name=None):
    """Splits data and applies standard scaling."""
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=test_size, random_state=random_state)
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    if save_scaler_name:
        os.makedirs(MODELS_DIR, exist_ok=True)
        joblib.dump(scaler, os.path.join(MODELS_DIR, save_scaler_name))
        
    return X_train_scaled, X_test_scaled, y_train, y_test, scaler
