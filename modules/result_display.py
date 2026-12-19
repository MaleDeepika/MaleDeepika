def prepare_result(raw, detection, risk):
    # The number shown in the browser is the exact number produced by detection.
    return {
        "input_type": raw["input_type"],
        "score": int(detection.get("score", 0)),
        "level": risk["level"],
        "indicators": detection.get("indicators", []),
        "advice": risk["advice"],
    }
