import os
import re
import html
import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack

class EmailPhishingDetector:
    """
    Production-grade Email Phishing & Spam Detector with Explainable AI (XAI).
    Extracts TF-IDF features and URL metrics to predict phishing risk,
    and provides word-level and sentence-level suspicion scores.
    """

    def __init__(self, model_path="Logistic.pkl", tfidf_path="tfidf.pkl", columns_path="columns.pkl"):
        # Resolve absolute paths or fallback to directory of script
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
        self.model_path = self._resolve_path(model_path, base_dir)
        self.tfidf_path = self._resolve_path(tfidf_path, base_dir)
        self.columns_path = self._resolve_path(columns_path, base_dir)
        
        self.model = None
        self.tfidf = None
        self.columns = None
        self.feature_names = None
        self.coefs = None
        self.url_coef = None
        self.vocab = None
        
        self._load_artifacts()

    def _resolve_path(self, path, base_dir):
        if os.path.isabs(path) and os.path.exists(path):
            return path
        candidate_rel = os.path.join(base_dir, path)
        if os.path.exists(candidate_rel):
            return candidate_rel
        if os.path.exists(path):
            return path
        return candidate_rel

    def _load_artifacts(self):
        """Loads trained model, vectorizer, and feature metadata."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Model file not found at: {self.model_path}")
        if not os.path.exists(self.tfidf_path):
            raise FileNotFoundError(f"TF-IDF file not found at: {self.tfidf_path}")

        self.model = joblib.load(self.model_path)
        self.tfidf = joblib.load(self.tfidf_path)
        
        if os.path.exists(self.columns_path):
            try:
                self.columns = joblib.load(self.columns_path)
            except Exception:
                self.columns = ['sender', 'receiver', 'subject', 'body', 'urls']
        else:
            self.columns = ['sender', 'receiver', 'subject', 'body', 'urls']

        self.feature_names = self.tfidf.get_feature_names_out()
        # The first N coefficients belong to TF-IDF; the last coefficient belongs to 'urls'
        self.coefs = self.model.coef_[0][:-1]
        self.url_coef = self.model.coef_[0][-1]
        self.vocab = self.tfidf.vocabulary_

    def extract_urls(self, text):
        """Extracts all URLs and links from email text using regex."""
        url_pattern = r'https?://[^\s<>"\')]+|www\.[^\s<>"\')]+'
        matches = re.findall(url_pattern, text, flags=re.IGNORECASE)
        # Deduplicate while preserving order
        seen = set()
        unique_urls = []
        for url in matches:
            cleaned = url.rstrip('.,;:')
            if cleaned.lower() not in seen:
                seen.add(cleaned.lower())
                unique_urls.append(cleaned)
        return unique_urls

    def parse_email_text(self, raw_text):
        """
        Parses raw email text. If headers like Subject:, From:, To: are present,
        it parses them; otherwise treats the whole input as the email body.
        """
        sender = ""
        receiver = ""
        subject = ""
        body = raw_text

        # Header detection patterns
        from_match = re.search(r'^(?:From|Sender):\s*(.+)$', raw_text, re.MULTILINE | re.IGNORECASE)
        to_match = re.search(r'^(?:To|Receiver):\s*(.+)$', raw_text, re.MULTILINE | re.IGNORECASE)
        subject_match = re.search(r'^Subject:\s*(.+)$', raw_text, re.MULTILINE | re.IGNORECASE)

        if from_match:
            sender = from_match.group(1).strip()
        if to_match:
            receiver = to_match.group(1).strip()
        if subject_match:
            subject = subject_match.group(1).strip()

        # Clean body text if headers were found
        cleaned_body = re.sub(r'^(?:From|Sender|To|Receiver|Subject|Date):\s*.*$', '', raw_text, flags=re.MULTILINE | re.IGNORECASE).strip()
        if cleaned_body:
            body = cleaned_body

        return {
            "sender": sender,
            "receiver": receiver,
            "subject": subject,
            "body": body,
            "full_text": f"{sender} {receiver} {subject} {body}".strip() if (sender or receiver or subject) else raw_text.strip()
        }

    def detect_heuristics(self, text, url_count):
        """Detects common cybersecurity phishing threat patterns."""
        text_lower = text.lower()
        findings = []

        urgency_patterns = [
            r'\b(?:urgent|immediately|action required|suspended|suspension|within 24 hours|account frozen|terminated)\b'
        ]
        for p in urgency_patterns:
            matches = re.findall(p, text_lower)
            if matches:
                findings.append({
                    "category": "Artificial Urgency",
                    "description": f"Urgency language detected: '{', '.join(set(matches))}'. Attackers use artificial deadlines to bypass critical thinking.",
                    "severity": "High"
                })
                break

        financial_patterns = [
            r'\b(?:wire transfer|bitcoin|cryptocurrency|wallet|gift card|won|prize|lottery|invoice|payment overdue|tax refund)\b'
        ]
        for p in financial_patterns:
            matches = re.findall(p, text_lower)
            if matches:
                findings.append({
                    "category": "Financial / Incentive Cue",
                    "description": f"Financial triggers detected: '{', '.join(set(matches))}'. Frequent in advance-fee and payment redirection scams.",
                    "severity": "Medium"
                })
                break

        credential_patterns = [
            r'\b(?:verify your account|login to verify|update password|reset password|click here|confirm your credentials|sign in to review)\b'
        ]
        for p in credential_patterns:
            matches = re.findall(p, text_lower)
            if matches:
                findings.append({
                    "category": "Credential Harvesting",
                    "description": f"Credential capture cues detected: '{', '.join(set(matches))}'. Legitimate institutions rarely ask for credentials via email links.",
                    "severity": "High"
                })
                break

        if url_count > 2:
            findings.append({
                "category": "Multiple Embedded Links",
                "description": f"Found {url_count} links in the email body. Multiple redirect links increase phishing risk.",
                "severity": "Medium"
            })
        elif url_count == 1:
            findings.append({
                "category": "Embedded Link",
                "description": "Found 1 embedded link. Inspect destination domain before clicking.",
                "severity": "Low"
            })

        # Check for IP-based links (e.g., http://192.168.1.1/login)
        if re.search(r'https?://(?:\d{1,3}\.){3}\d{1,3}', text):
            findings.append({
                "category": "Raw IP Address Link",
                "description": "URL points directly to a numerical IP address instead of a recognized domain name. Highly characteristic of phishing.",
                "severity": "Critical"
            })

        return findings

    def explain_words(self, text, top_k=15):
        """
        Computes word-level attribution:
        Contribution = TF-IDF(word) * Model_Coefficient(word)
        Positive contribution indicates the word drives the email towards Phishing.
        """
        X_text = self.tfidf.transform([text])
        row = X_text.tocoo()

        phish_words = []
        safe_words = []

        for col_idx, tfidf_val in zip(row.col, row.data):
            word = self.feature_names[col_idx]
            coef = self.coefs[col_idx]
            contribution = float(tfidf_val * coef)

            item = {
                "word": word,
                "contribution": round(contribution, 4),
                "coefficient": round(float(coef), 4),
                "tfidf": round(float(tfidf_val), 4)
            }

            if contribution > 0:
                phish_words.append(item)
            elif contribution < 0:
                safe_words.append(item)

        phish_words.sort(key=lambda x: x["contribution"], reverse=True)
        safe_words.sort(key=lambda x: x["contribution"])  # Most negative first

        return {
            "phish_words": phish_words[:top_k],
            "safe_words": safe_words[:top_k]
        }

    def explain_sentences(self, text, top_k=5):
        """
        Breaks email into sentences and calculates the phishing impact score
        for each sentence to isolate the most suspicious sentences.
        """
        raw_sentences = re.split(r'[\r\n]+|(?<=[.!?])\s+', text)
        sentences = [s.strip() for s in raw_sentences if len(s.strip()) > 6]

        if not sentences:
            return []

        scored_sentences = []
        for sent in sentences:
            sx = self.tfidf.transform([sent])
            score = float(sx.dot(self.coefs)[0])
            
            # Risk label for sentence
            if score >= 0.5:
                status = "High Suspicion"
                badge_color = "#ff4d4f"
            elif score >= 0.15:
                status = "Moderate Suspicion"
                badge_color = "#faad14"
            elif score > -0.2:
                status = "Neutral"
                badge_color = "#8c8c8c"
            else:
                status = "Legitimate Indicator"
                badge_color = "#52c41a"

            scored_sentences.append({
                "sentence": sent,
                "score": round(score, 3),
                "status": status,
                "badge_color": badge_color
            })

        scored_sentences.sort(key=lambda x: x["score"], reverse=True)
        return scored_sentences[:top_k]

    def highlight_email_html(self, text, suspicious_words):
        """
        Produces HTML-safe rendered preview with suspicious tokens highlighted inline.
        """
        escaped_text = html.escape(text)
        if not suspicious_words:
            return escaped_text

        # Highlight words from longest to shortest to prevent sub-string collision
        words_to_highlight = sorted([w["word"] for w in suspicious_words], key=len, reverse=True)

        for w in words_to_highlight:
            pattern = re.compile(rf'\b({re.escape(w)})\b', flags=re.IGNORECASE)
            escaped_text = pattern.sub(
                r"<mark style='background-color: rgba(248, 81, 73, 0.22); color: #ff7b72; border-bottom: 1.5px solid #f85149; padding: 1px 3px; border-radius: 2px; font-weight: 500;'>\1</mark>",
                escaped_text
            )

        return escaped_text

    def analyze(self, raw_text, custom_url_count=None):
        """
        Complete analysis pipeline:
        1. Parsing & feature extraction
        2. Model inference & probability calibration
        3. Word-level attribution
        4. Sentence-level suspicion ranking
        5. Heuristic pattern detection
        """
        if not raw_text or not raw_text.strip():
            return {
                "error": "Empty email text provided. Please enter email content to analyze."
            }

        parsed = self.parse_email_text(raw_text)
        detected_urls = self.extract_urls(raw_text)
        url_count = len(detected_urls) if custom_url_count is None else custom_url_count

        # Build combined text for TF-IDF
        input_text = parsed["full_text"]

        # Vectorization
        X_text = self.tfidf.transform([input_text])
        urls_matrix = csr_matrix(np.array([[url_count]]))
        X = hstack([X_text, urls_matrix])

        # Prediction & Probabilities
        prediction_class = int(self.model.predict(X)[0])
        probabilities = self.model.predict_proba(X)[0]
        safe_prob = float(probabilities[0] * 100)
        phish_prob = float(probabilities[1] * 100)

        # Risk Tier Assessment
        if phish_prob >= 60.0:
            verdict = "PHISHING DETECTED"
            risk_tier = "High Risk"
            verdict_color = "#ff4d4f"
            summary_desc = "This email exhibits significant indicators characteristic of phishing scams or malicious intent."
        elif phish_prob >= 35.0:
            verdict = "SUSPICIOUS / REVIEW ADVISED"
            risk_tier = "Moderate Risk"
            verdict_color = "#faad14"
            summary_desc = "This email displays several warning signs. Caution is strongly advised before clicking links or replying."
        else:
            verdict = "LEGITIMATE / SAFE"
            risk_tier = "Low Risk"
            verdict_color = "#52c41a"
            summary_desc = "No dominant phishing indicators detected. The content aligns with legitimate email patterns."

        # Explainability calculations
        word_explanations = self.explain_words(input_text, top_k=15)
        sentence_explanations = self.explain_sentences(raw_text, top_k=6)
        heuristics = self.detect_heuristics(raw_text, url_count)
        highlighted_html = self.highlight_email_html(raw_text, word_explanations["phish_words"])

        return {
            "status": "success",
            "prediction": prediction_class,
            "verdict": verdict,
            "risk_tier": risk_tier,
            "verdict_color": verdict_color,
            "summary_desc": summary_desc,
            "phishing_confidence": round(phish_prob, 2),
            "safe_confidence": round(safe_prob, 2),
            "url_count": url_count,
            "detected_urls": detected_urls,
            "parsed_fields": parsed,
            "suspicious_words": word_explanations["phish_words"],
            "safe_words": word_explanations["safe_words"],
            "suspicious_sentences": sentence_explanations,
            "heuristics": heuristics,
            "highlighted_html": highlighted_html
        }

