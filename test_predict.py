"""
Test suite for Email Phishing & Spam Detector.
Validates model loading, prediction probabilities, explainability, and edge cases.
"""

from src.detector import EmailPhishingDetector

def test_detector_pipeline():
    print("[*] Initializing EmailPhishingDetector...")
    detector = EmailPhishingDetector()
    assert detector.model is not None, "Model failed to load"
    assert detector.tfidf is not None, "TF-IDF vectorizer failed to load"
    print("[+] Detector artifacts loaded successfully.")

    # Test Case 1: High Risk Phishing Email
    phishing_email = """Subject: URGENT: Claim your $5,000,000 lottery cash prize and custom payment!
Dear winner,
Your email has won the international lottery prize. To process your direct payment wire transfer immediately, click here:
http://international-lottery-wire.cc/claim.php
Failure to claim within 24 hours will cancel your payment and rewards.
"""

    print("\n" + "="*50)
    print("TEST CASE 1: Phishing Email Evaluation")
    print("="*50)
    res_phish = detector.analyze(phishing_email)
    print(f"Verdict        : {res_phish['verdict']}")
    print(f"Risk Tier      : {res_phish['risk_tier']}")
    print(f"Phishing Score : {res_phish['phishing_confidence']}%")
    print(f"Safe Score     : {res_phish['safe_confidence']}%")
    print(f"Detected URLs  : {res_phish['detected_urls']}")
    print(f"Top Phish Words: {[w['word'] for w in res_phish['suspicious_words'][:5]]}")
    print(f"Top Suspicious Sentences:")
    for s in res_phish['suspicious_sentences'][:2]:
        print(f"  - [{s['score']}] {s['sentence']}")

    assert res_phish['phishing_confidence'] >= 60.0, "Expected high phishing confidence"
    assert res_phish['verdict'] == "PHISHING DETECTED", "Expected PHISHING DETECTED verdict"
    assert len(res_phish['suspicious_words']) > 0, "Expected suspicious words to be detected"
    print("[+] Test Case 1 Passed!")

    # Test Case 2: Legitimate Work / Ham Email
    legit_email = """From: sarah.jenkins@company.org
To: dev-team@company.org
Subject: Project sprint sync notes and roadmap review

Hi team,
Thanks for attending today's project sprint planning meeting.
Please find the meeting summary and action items below:
1. Review the open source pull requests on our repository.
2. Complete documentation updates by Friday afternoon.
3. Test the staging deployment with the QA team.

Have a wonderful week,
Sarah Jenkins
Engineering Lead"""

    print("\n" + "="*50)
    print("TEST CASE 2: Legitimate Ham Email Evaluation")
    print("="*50)
    res_legit = detector.analyze(legit_email)
    print(f"Verdict        : {res_legit['verdict']}")
    print(f"Risk Tier      : {res_legit['risk_tier']}")
    print(f"Phishing Score : {res_legit['phishing_confidence']}%")
    print(f"Safe Score     : {res_legit['safe_confidence']}%")
    print(f"Top Safe Words : {[w['word'] for w in res_legit['safe_words'][:5]]}")

    assert res_legit['safe_confidence'] > 70.0, "Expected high legitimate confidence"
    assert res_legit['verdict'] == "LEGITIMATE / SAFE", "Expected LEGITIMATE / SAFE verdict"
    print("[+] Test Case 2 Passed!")

    # Test Case 3: Empty input handling
    res_empty = detector.analyze("")
    assert "error" in res_empty, "Expected error handling on empty input"
    print("\n[+] Test Case 3 (Edge Cases) Passed!")

    print("\n" + "="*50)
    print("[+] ALL SYSTEM TESTS PASSED SUCCESSFULLY!")
    print("="*50)

if __name__ == "__main__":
    test_detector_pipeline()
