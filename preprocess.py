import pandas as pd

# Load dataset
df = pd.read_csv("data/windows-malwares/DLLs_Imported.csv")

# Drop SHA256 (not useful for ML)
df = df.drop(columns=['SHA256'])

# Convert multi-class Type to binary
# 0 -> Benign, others -> Malware
df['Type'] = df['Type'].apply(lambda x: 0 if x == 0 else 1)

# Separate features and labels
X = df.drop(columns=['Type'])
y = df['Type']

# Print confirmation
print("Preprocessing completed!")
print("Feature shape:", X.shape)
print("Label distribution:")
print(y.value_counts())
