# 🛡️ PhishGuard: Explainable AI Email Phishing & Spam Detector

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.30%2B-FF4B4B.svg?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.3%2B-F7931E.svg?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Model Accuracy](https://img.shields.io/badge/Accuracy-99.68%25-brightgreen.svg)]()
[![ROC-AUC](https://img.shields.io/badge/ROC--AUC-0.9998-success.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An end-to-end Machine Learning system that classifies emails as **Phishing** or **Legitimate (Ham)** with high accuracy, accompanied by an **Explainable AI (XAI)** engine that identifies the specific words, sentences, and cybersecurity threat patterns driving each prediction.

---

## 🌟 Key Features

- **⚡ Instant 1-Click Analysis**: Paste any email copied from your inbox or client, click **ANALYSE**, and receive an immediate security evaluation.
- **🎯 Calibrated Confidence Scoring**: View the exact probability percentage (e.g., `94.5% Phishing Threat`) rather than a simple black-box binary output.
- **🔤 Word-Level Explainability**: Visual badges displaying the exact keywords driving the phishing classification, calculated via log-odds TF-IDF coefficient attribution.
- **📑 Sentence-Level Risk Breakdown**: Isolates individual sentences from the email and ranks them by suspicion score to identify fraudulent calls-to-action.
- **👁️ Inline Text Highlighting**: Renders a formatted preview of the email with malicious keywords highlighted in context.
- **🔗 Automated URL & Link Intelligence**: Automatically parses and counts embedded hyperlinks and flags suspicious IP addresses or URL counts.
- **🛡️ Cybersecurity Heuristic Engine**: Checks for artificial urgency, credential harvesting cues, and financial redirection patterns.
- **📦 Pre-Trained Weights Included**: Ready to run out-of-the-box (`Logistic.pkl` & `tfidf.pkl` are <250 KB total).

---

## 🏗️ System Architecture & Workflow

```mermaid
flowchart TD
    subgraph Frontend ["Streamlit UI (App.py)"]
        A["User Input: Copied Email"] --> B["Click 'ANALYSE'"]
        B --> C["Result Slide & Analytics Dashboard"]
    end

    subgraph Pipeline ["Detection Engine (src/detector.py)"]
        A --> P1["Email Header & URL Regex Parser"]
        P1 --> P2["TF-IDF Vectorizer (5,000 N-Grams)"]
        P1 --> P3["Sparse URL Feature Extraction"]
        P2 & P3 --> P4["Logistic Regression Classifier"]
        P4 --> P5["Confidence Probability (Calibrated)"]
        
        P2 & P4 --> E1["Word Attribution: TF-IDF × Model Weights"]
        P1 & P4 --> E2["Sentence-Level Suspicion Scoring"]
        P1 --> E3["Heuristic Engine (Urgency, Credential Risks)"]
    end

    P5 & E1 & E2 & E3 --> C
```

---

## 📊 Model Performance & Benchmarks

Trained and evaluated on **39,154 verified emails** using a stratified 70/30 train-test split:

| Metric | Score |
| :--- | :--- |
| **Accuracy** | **99.68%** |
| **Precision** | **99.71%** |
| **Recall** | **99.71%** |
| **F1-Score** | **99.71%** |
| **ROC-AUC** | **0.9998** |

### Confusion Matrix (Test Set: 11,747 Emails)
```text
                  Predicted Safe     Predicted Phish
Actual Safe           5,175                 19
Actual Phish             19              6,534
```

---

## 📁 Repository Structure

```text
Phising Email/
├── .gitignore               # Excludes large data.csv (68MB), environments & caches
├── LICENSE                  # MIT License
├── README.md                # Project overview and documentation
├── PROJECT_DEEP_DIVE.md     # In-depth technical architecture & interview FAQ
├── requirements.txt         # Pinned Python package dependencies
├── App.py                   # Full-featured Streamlit frontend application
├── Main.py                  # Entry point for training pipeline
├── train.py                 # Modular training, metrics logging & schema export
├── test_predict.py          # Automated unit & pipeline test suite
├── model_metrics.json       # Exported model evaluation results
├── data_sample.csv          # 100-row lightweight schema sample for Git inspection
├── Logistic.pkl             # Trained Logistic Regression weights (40 KB)
├── tfidf.pkl                # Trained TF-IDF Vectorizer vocabulary (182 KB)
├── columns.pkl              # Feature column definitions
└── src/
    ├── __init__.py          # Package initialization
    └── detector.py          # Core detector & explainability engine
```

---

## 🚀 Quickstart Guide

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/phishing-email-detection.git
cd phishing-email-detection
```

### 2. Create and Activate Virtual Environment
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Launch the Web Application
```bash
streamlit run App.py
```
*The app will automatically open in your browser at `http://localhost:8501`.*

---

## 🧪 Running Automated Tests

Run the test suite to verify model inference, explainability scoring, and edge-case handling:
```bash
python test_predict.py
```

---

## 🔄 Retraining the Model

To retrain the model on the full `data.csv` dataset:
```bash
python train.py --data data.csv --max_features 5000 --test_size 0.3
```

---

## 📖 Deep Dive & Interview FAQ

For an in-depth explanation of how text is converted into numbers (TF-IDF), mathematical formulations of feature contributions, dataset analysis, and a comprehensive collection of viva/interview questions, read [PROJECT_DEEP_DIVE.md](PROJECT_DEEP_DIVE.md).

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).

