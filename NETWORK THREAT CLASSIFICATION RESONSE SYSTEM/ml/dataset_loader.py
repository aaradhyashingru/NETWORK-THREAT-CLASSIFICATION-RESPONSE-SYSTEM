import os
import glob
import pandas as pd
from ml.feature_mapper import COLUMN_MAPPING, map_label
from ml.feature_schema import FEATURE_ORDER

DATASETS_DIR = os.path.join("datasets", "CSE-CIC-IDS2018")

def clean_column_names(df):
    """Strip whitespace and unify casing for dataset columns."""
    df.columns = [col.strip() for col in df.columns]
    return df

def load_dataset(target_classes=None, max_rows_per_file=None):
    """
    Loads CSE-CIC-IDS2018 dataset files, applies column mapping,
    and returns a combined DataFrame.
    """
    csv_files = glob.glob(os.path.join(DATASETS_DIR, "*.csv"))
    if not csv_files:
        print(f"Warning: No CSV files found in {DATASETS_DIR}. Please provide dataset files.")
        return pd.DataFrame()
        
    df_list = []
    for file in csv_files:
        print(f"Loading {file}...")
        try:
            df = pd.read_csv(file, nrows=max_rows_per_file, low_memory=False)
            df = clean_column_names(df)
            
            # Map column names
            df.rename(columns=COLUMN_MAPPING, inplace=True)
            
            # Keep columns we mapped from raw CIC-style names, AND columns
            # already using our own engineered schema directly (e.g. the
            # generated original_dataset.csv already has flow_duration,
            # unique_dst_ports, failed_conn_ratio, etc. as column names --
            # COLUMN_MAPPING alone was silently dropping most of those
            # since it only lists raw CIC column names as values, which
            # left them backfilled as constant 0.0 by preprocess_data() and
            # meant models never actually learned from them).
            cols_to_keep = [c for c in df.columns if c in COLUMN_MAPPING.values() or c in FEATURE_ORDER]
            if 'Label' not in cols_to_keep and 'Label' in df.columns:
                cols_to_keep.append('Label')
                
            df = df[cols_to_keep]
            
            # Map labels
            if 'Label' in df.columns:
                df['Mapped_Label'] = df['Label'].apply(map_label)
                if target_classes:
                    df = df[df['Mapped_Label'].isin(target_classes)]
                    
            df_list.append(df)
        except Exception as e:
            print(f"Error loading {file}: {e}")
            
    if not df_list:
        return pd.DataFrame()
        
    combined_df = pd.concat(df_list, ignore_index=True)
    return combined_df
