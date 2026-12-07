import pandas as pd

def build_feature_frame(behavior_data):
    df = pd.DataFrame(behavior_data)

    df = df.drop(columns=["pid"], errors="ignore")

    return df
