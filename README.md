# ScamShield – AI Financial Scam Detector (Scoring Fix V4)

## Run the correct project copy
1. Extract this ZIP into a new folder.
2. Open that extracted `ScamShield_Neon_Dashboard` folder.
3. Double-click `RUN_SCAMSHIELD.bat` (Windows), or run `python app.py` in this folder.
4. Open http://127.0.0.1:5000.
5. Confirm the page footer says **SCORING FIX V4**. The terminal also prints the exact `app.py` path.

If an older server is already running, stop it first with **CTRL+C** in its terminal. Close the old browser tab and open the URL again after starting V4. Do not run an older extracted folder.

## Verify scoring
Run `python test_scoring.py` from this folder. It checks the exact prize message from the screenshot (expected 95/100), KYC phishing, OTP theft, suspicious direct-IP website, and a normal message.

## Notes
This is an explainable, rule-based educational prototype. It does not query live threat-intelligence databases, verify sender identity, or guarantee that a low-risk message is safe.
