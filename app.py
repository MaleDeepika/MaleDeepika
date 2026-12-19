from flask import Flask, render_template, request
from modules.input_collection import collect_input
from modules.preprocessing import preprocess_text
from modules.scam_detection import detect_scam
from modules.risk_assessment import assess_risk
from modules.result_display import prepare_result

APP_VERSION = "SCAMSHIELD SCORING FIX V4"
app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result, content, input_type = None, "", "sms"
    if request.method == "POST":
        content = request.form.get("content", "").strip()
        input_type = request.form.get("input_type", "sms")
        if input_type not in {"sms", "email", "website"}:
            input_type = "sms"
        if content and len(content) <= 10000:
            raw = collect_input(content, input_type)
            detection = detect_scam(preprocess_text(content), input_type, content)
            risk = assess_risk(detection)
            print(f"{APP_VERSION} | APP FILE: {__file__} | INPUT TYPE: {input_type} | DETECTOR SCORE: {detection.get('score')} | DISPLAY SCORE: {risk.get('score')}", flush=True)
            result = prepare_result(raw, detection, risk)
        elif len(content) > 10000:
            content = content[:10000]
    return render_template("index.html", result=result, content=content, input_type=input_type)

if __name__ == "__main__":
    print(f"\n{APP_VERSION}", flush=True)
    print(f"Running app.py from: {__file__}", flush=True)
    print("Open http://127.0.0.1:5000 in your browser. Press CTRL+C to stop.\n", flush=True)
    app.run(host="127.0.0.1", port=5000, debug=False)
