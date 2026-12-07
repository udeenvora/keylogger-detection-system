"""
Optimized CSV prediction with chunk loading for large files
"""

import pandas as pd
import numpy as np
import os
import sys

def predict_from_csv(csv_path, max_rows=10000):
    """
    Predict from CSV with automatic sampling for large files
    
    Args:
        csv_path: Path to CSV
        max_rows: Maximum rows to process (default: 10,000)
    """
    print(f"\n{'='*70}")
    print("CSV MALWARE SCANNER")
    print(f"{'='*70}\n")
    
    try:
        # Import joblib
        print("[1/7] Loading dependencies...")
        import joblib
        print("      ✓ Dependencies loaded")
        
        # Check files exist
        print("[2/7] Validating files...")
        if not os.path.exists(csv_path):
            return f"Error: CSV not found: {csv_path}"
        
        model_path = 'models/keylogger_detector_merged_model.pkl'
        if not os.path.exists(model_path):
            return f"Error: Model not found: {model_path}"
        
        # Check file size
        csv_size_mb = os.path.getsize(csv_path) / (1024 * 1024)
        print(f"      ✓ CSV size: {csv_size_mb:.2f} MB")
        
        # Warn if very large
        if csv_size_mb > 500:
            print(f"      ⚠ Large file detected! Will sample {max_rows:,} rows")
        
        # Count total rows (fast method)
        print("[3/7] Analyzing CSV structure...")
        with open(csv_path, 'r') as f:
            total_rows = sum(1 for _ in f) - 1  # -1 for header
        
        print(f"      ✓ Total rows in file: {total_rows:,}")
        
        # Load CSV (with sampling if needed)
        print(f"[4/7] Loading CSV data...")
        
        if total_rows > max_rows:
            print(f"      ⚠ Sampling {max_rows:,} of {total_rows:,} rows")
            # Random sample for better representation
            skip_rows = sorted(np.random.choice(
                range(1, total_rows + 1), 
                total_rows - max_rows, 
                replace=False
            ))
            df = pd.read_csv(csv_path, skiprows=skip_rows)
        else:
            df = pd.read_csv(csv_path)
        
        print(f"      ✓ Loaded {len(df):,} rows, {len(df.columns)} columns")
        
        # Load model
        print("[5/7] Loading ML model...")
        model = joblib.load(model_path)
        print(f"      ✓ Model: {type(model).__name__}")
        
        # Prepare features
        print("[6/7] Preparing features...")
        
        # Drop non-feature columns
        drop_cols = ['SHA256', 'Type', 'Label', 'Malware', 'Class', 'Unnamed: 0', 'md5']
        dropped = [col for col in drop_cols if col in df.columns]
        
        if dropped:
            df = df.drop(columns=dropped)
            print(f"      ✓ Dropped: {', '.join(dropped)}")
        
        print(f"      ✓ Features: {len(df.columns)}")
        
        # Predict
        print("[7/7] Running prediction...")
        predictions = model.predict(df)
        print("      ✓ Prediction complete")
        
        # Calculate results
        malware_count = int(np.sum(predictions))
        total_analyzed = len(predictions)
        benign_count = total_analyzed - malware_count
        
        # Build result
        result = "\n" + "="*70 + "\n"
        result += "SCAN RESULTS\n"
        result += "="*70 + "\n\n"
        result += f"File: {os.path.basename(csv_path)}\n"
        result += f"File size: {csv_size_mb:.2f} MB\n"
        result += f"Total rows in file: {total_rows:,}\n"
        result += f"Samples analyzed: {total_analyzed:,}\n\n"
        result += f"Malware detected: {malware_count:,}\n"
        result += f"Benign samples: {benign_count:,}\n\n"
        
        if malware_count > 0:
            percentage = (malware_count / total_analyzed) * 100
            result += f"⚠️  THREATS DETECTED!\n"
            result += f"    Detection rate: {percentage:.1f}%\n"
            
            if total_analyzed < total_rows:
                result += f"\n    Note: Results based on {total_analyzed:,} sample rows\n"
        else:
            result += "✓  No malware detected\n"
            result += "   All analyzed samples appear benign\n"
        
        result += "\n" + "="*70
        
        return result
    
    except MemoryError:
        return ("Out of memory error!\n\n"
                "The CSV file is too large.\n"
                "Try with a smaller sample or increase max_rows parameter.")
    
    except Exception as e:
        import traceback
        return (f"Error: {str(e)}\n\n"
                f"Type: {type(e).__name__}\n\n"
                f"Traceback:\n{traceback.format_exc()}")


if __name__ == '__main__':
    if len(sys.argv) > 1:
        csv_file = sys.argv[1]
        
        # Optional: specify max_rows
        max_rows = 10000
        if len(sys.argv) > 2:
            max_rows = int(sys.argv[2])
        
        result = predict_from_csv(csv_file, max_rows=max_rows)
        print(result)
    else:
        print("Usage: python predict.py <csv_file> [max_rows]")
        print("\nExamples:")
        print("  python predict.py data\\windows-malwares\\API_Functions.csv")
        print("  python predict.py data\\windows-malwares\\API_Functions.csv 5000")