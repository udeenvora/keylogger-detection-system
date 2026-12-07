import pandas as pd

# -----------------------------
# STEP 1: Load all datasets
# -----------------------------

api_df = pd.read_csv("data/windows-malwares/API_Functions.csv")
dll_df = pd.read_csv("data/windows-malwares/DLLs_Imported.csv")
pe_header_df = pd.read_csv("data/windows-malwares/PE_Header.csv")
pe_section_df = pd.read_csv("data/windows-malwares/PE_Section.csv")

print("Datasets loaded successfully!\n")

# -----------------------------
# STEP 2: Basic sanity checks
# -----------------------------

print("Shapes before merge:")
print("API Functions:", api_df.shape)
print("DLLs Imported:", dll_df.shape)
print("PE Header:", pe_header_df.shape)
print("PE Section:", pe_section_df.shape)

# Ensure required columns exist
required_cols = ["SHA256", "Type"]

for name, df in {
    "API": api_df,
    "DLL": dll_df,
    "PE Header": pe_header_df,
    "PE Section": pe_section_df
}.items():
    for col in required_cols:
        if col not in df.columns:
            raise ValueError(f"{col} missing in {name} dataset")

print("\nAll required columns are present.")

# -----------------------------
# STEP 3: Drop duplicate 'Type'
# Keep 'Type' only from DLL dataset
# -----------------------------

api_df = api_df.drop(columns=["Type"])
pe_header_df = pe_header_df.drop(columns=["Type"])
pe_section_df = pe_section_df.drop(columns=["Type"])

print("Dropped duplicate Type columns.\n")

# -----------------------------
# STEP 4: Merge datasets
# -----------------------------

# Merge DLL + API
merged_df = pd.merge(
    dll_df,
    api_df,
    on="SHA256",
    how="inner"
)
print("After merging DLL + API:", merged_df.shape)

# Merge PE Header
merged_df = pd.merge(
    merged_df,
    pe_header_df,
    on="SHA256",
    how="inner"
)
print("After merging PE Header:", merged_df.shape)

# Merge PE Section
merged_df = pd.merge(
    merged_df,
    pe_section_df,
    on="SHA256",
    how="inner"
)
print("After merging PE Section:", merged_df.shape)

# -----------------------------
# STEP 5: Final cleanup
# -----------------------------

# Drop SHA256 (not a feature)
merged_df = merged_df.drop(columns=["SHA256"])

print("\nFinal dataset shape:", merged_df.shape)
print("\nClass distribution:")
print(merged_df["Type"].value_counts())

# -----------------------------
# STEP 6: Save final dataset
# -----------------------------

output_path = "data/windows-malwares/final_merged_dataset.csv"
merged_df.to_csv(output_path, index=False)

print(f"\n✅ Final merged dataset saved at: {output_path}")
