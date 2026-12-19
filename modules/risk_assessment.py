def assess_risk(detection):
    # Preserve the detector's score. Do not recalculate or replace it with a fixed value.
    score = max(0, min(100, int(detection.get("score", 0))))
    if score >= 60:
        level = "High"
        advice = "HIGH RISK: Do not click links, reply, pay, or share OTPs, passwords, PINs or card details. Contact the organisation only through its official app, a verified phone number, or a website you type yourself."
    elif score >= 30:
        level = "Medium"
        advice = "MEDIUM RISK: Pause and verify independently. Do not use links or contact details in the message."
    else:
        level = "Low"
        advice = "LOW RISK: No strong configured warning signs were detected. This is not proof of safety."
    return {"score": score, "level": level, "advice": advice}
