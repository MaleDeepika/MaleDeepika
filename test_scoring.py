from modules.preprocessing import preprocess_text
from modules.scam_detection import detect_scam
from modules.risk_assessment import assess_risk
from modules.result_display import prepare_result
from modules.input_collection import collect_input

samples = [
    ("sms", "Congratulations! You have won Rs. 25,00,000 in our lucky draw. Pay Rs. 2500 processing fees to claim your prize. Contact us immediately.", 95, "High"),
    ("sms", "Your SBI bank account has been blocked. Update KYC immediately by clicking https://sbi-kyc-update.example.com",100, "High"),
    ("sms", "Your bank account will be blocked. Send your OTP now to verify your account.", 100, "High"),
    ("website", "http://192.0.2.10/login", 98, "High"),
    ("sms", "Your college library book is due tomorrow.", 0, "Low"),
]

for kind, message, expected_score, expected_level in samples:
    raw = collect_input(message, kind)
    detection = detect_scam(preprocess_text(message), kind, message)
    risk = assess_risk(detection)
    result = prepare_result(raw, detection, risk)
    assert result["score"] == detection["score"] == risk["score"], (message, detection, risk, result)
    assert result["score"] == expected_score, (message, expected_score, result["score"])
    assert result["level"] == expected_level, (message, expected_level, result["level"])
    print(f"PASS: {result['score']:3}/100 | {result['level']:4} | {message}")

print("\nAll scoring regression tests passed.")
