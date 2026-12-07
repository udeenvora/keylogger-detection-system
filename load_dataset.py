import pandas as pd

# Load the dataset
df = pd.read_csv("data/windows-malwares/DLLs_Imported.csv")


# Show basic information
print("Dataset loaded successfully!")
print("Shape (rows, columns):", df.shape)

# Show first 5 rows
print("\nFirst 5 rows:")
print(df.head())

# Show column names
print("\nColumn names:")
print(df.columns)

# Check label distribution
print("\nClass distribution:")
print(df['Type'].value_counts())
