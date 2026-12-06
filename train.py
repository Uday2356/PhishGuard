import os
import json
import argparse
import pandas as pd
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    classification_report,
    confusion_matrix
)
import joblib

def load_and_preprocess_data(csv_path):
    """
    Loads dataset and performs null value handling and feature engineering.
    """
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at {csv_path}")

    print(f"[*] Loading dataset from: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"[+] Loaded {len(df):,} records with columns: {list(df.columns)}")

    # Clean text columns
    df["sender"] = df["sender"].fillna("")
    df["receiver"] = df["receiver"].fillna("")
    df["subject"] = df["subject"].fillna("")
    df["body"] = df["body"].fillna("")
    
    # Clean numeric URLs column
    df["urls"] = pd.to_numeric(df["urls"], errors="coerce").fillna(0)

    # Combine text fields
    df["email_text"] = (
        df["sender"].astype(str) + " " +
        df["receiver"].astype(str) + " " +
        df["subject"].astype(str) + " " +
        df["body"].astype(str)
    )

    return df

def train_phishing_model(df, max_features=5000, test_size=0.3, random_state=42):
    """
    Trains TF-IDF vectorizer and Logistic Regression classifier.
    """
    print(f"[*] Fitting TF-IDF Vectorizer (max_features={max_features})...")
    tfidf = TfidfVectorizer(
        max_features=max_features,
        stop_words="english"
    )
    X_text = tfidf.fit_transform(df["email_text"])

    # Combine text features with URL numeric feature
    print("[*] Stacking sparse TF-IDF features with URL metrics...")
    X = hstack([
        X_text,
        df[["urls"]].values
    ])
    y = df["label"].astype(int)

    # Train / Test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    print(f"[+] Train set: {X_train.shape[0]:,} | Test set: {X_test.shape[0]:,}")

    # Model training
    print("[*] Training Logistic Regression model...")
    model = LogisticRegression(max_iter=1000, C=1.0, random_state=random_state)
    model.fit(X_train, y_train)

    # Evaluation
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    roc_auc = roc_auc_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred).tolist()

    metrics = {
        "dataset_size": len(df),
        "phishing_count": int((df["label"] == 1).sum()),
        "legitimate_count": int((df["label"] == 0).sum()),
        "accuracy": round(float(accuracy), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "roc_auc": round(float(roc_auc), 4),
        "confusion_matrix": cm
    }

    print("\n" + "="*50)
    print("MODEL EVALUATION RESULTS")
    print("="*50)
    print(f"Accuracy : {accuracy * 100:.2f}%")
    print(f"Precision: {precision * 100:.2f}%")
    print(f"Recall   : {recall * 100:.2f}%")
    print(f"F1 Score : {f1 * 100:.2f}%")
    print(f"ROC-AUC  : {roc_auc:.4f}")
    print("\nClassification Report:\n", classification_report(y_test, y_pred, target_names=["Legitimate (0)", "Phishing (1)"]))
    print("Confusion Matrix (Rows: Actual, Cols: Pred):")
    print(np.array(cm))
    print("="*50 + "\n")

    return model, tfidf, metrics

def save_artifacts(model, tfidf, metrics, sample_df=None):
    """
    Saves trained models, feature definitions, evaluation metrics, and sample data.
    """
    print("[*] Saving model artifacts...")
    joblib.dump(model, "Logistic.pkl")
    joblib.dump(tfidf, "tfidf.pkl")
    joblib.dump(["sender", "receiver", "subject", "body", "urls"], "columns.pkl")

    with open("model_metrics.json", "w") as f:
        json.dump(metrics, f, indent=4)

    print("[+] Saved Logistic.pkl, tfidf.pkl, columns.pkl, model_metrics.json")

    # Save lightweight sample dataset (100 rows) for GitHub
    if sample_df is not None:
        sample_path = "data_sample.csv"
        sample_df.head(100).to_csv(sample_path, index=False)
        print(f"[+] Exported schema sample ({min(100, len(sample_df))} rows) to: {sample_path}")

def main():
    parser = argparse.ArgumentParser(description="Train Phishing Email Detection Model")
    parser.add_argument("--data", type=str, default="data.csv", help="Path to raw dataset CSV")
    parser.add_argument("--max_features", type=int, default=5000, help="Maximum TF-IDF features")
    parser.add_argument("--test_size", type=float, default=0.3, help="Test split ratio")
    args = parser.parse_args()

    df = load_and_preprocess_data(args.data)
    model, tfidf, metrics = train_phishing_model(df, max_features=args.max_features, test_size=args.test_size)
    save_artifacts(model, tfidf, metrics, sample_df=df)
    print("[+] Pipeline execution finished successfully.")

if __name__ == "__main__":
    main()
