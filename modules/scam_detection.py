"""Explainable rule-based scam detection for SMS, email and website URLs."""
import re
import ipaddress
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy"}
BRANDS = ("sbi", "hdfc", "icici", "axis", "paypal", "paytm", "phonepe", "amazon")


def _has(pattern, text):
    return bool(re.search(pattern, text or "", re.I | re.S))


def _urls(text):
    found = re.findall(r"(?i)\b(?:https?://|www\.)[^\s<>\[\]{}\"']+", text or "")
    return [u.rstrip(".,;:!?)]}") for u in found]


def _url_checks(url):
    findings = []
    candidate = url.strip()
    if not re.match(r"(?i)^https?://", candidate):
        candidate = "http://" + candidate
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if not host:
            return [("URL has no valid hostname", 25)]
        try:
            ipaddress.ip_address(host)
            findings.append(("Website uses a direct IP address", 45))
        except ValueError:
            pass
        if parsed.scheme == "http":
            findings.append(("Website does not use HTTPS", 8))
        if parsed.username or parsed.password or "@" in parsed.netloc:
            findings.append(("URL contains a misleading @ or user-info section", 35))
        if host in SHORTENERS:
            findings.append(("URL hides its destination using a shortener", 15))
        if len(host.split(".")) >= 4:
            findings.append(("URL contains multiple subdomains", 25))
        if host.count("-") >= 2:
            findings.append(("URL hostname contains multiple hyphens", 18))
        lure_words = ("login", "verify", "secure", "account", "update", "claim", "refund", "bank", "kyc", "prize")
        if any(word in host for word in lure_words):
            findings.append(("URL hostname uses account, verification or claim wording", 20))
        if any(word in (parsed.path or "").lower() for word in ("login", "verify", "kyc", "account", "claim", "refund")):
            findings.append(("URL path leads to a login, verification or claim page", 20))
        if any(brand in host for brand in BRANDS) and ("-" in host or len(host.split(".")) >= 4):
            findings.append(("URL may imitate a known brand", 30))
    except Exception:
        findings.append(("URL format is malformed or unusual", 20))
    return findings


def detect_scam(cleaned_text, input_type, original_text):
    text = (original_text or cleaned_text or "").lower()
    indicators, seen, score = [], set(), 0

    def add(label, points):
        nonlocal score
        if label not in seen:
            seen.add(label)
            indicators.append(label)
            score += points

    credential = _has(r"\b(?:otp|one[- ]time password|password|passcode|pin|cvv|upi pin|atm pin|card number|bank details)\b", text)
    asks_credential = credential and _has(r"\b(?:share|send|provide|enter|tell|submit|confirm|verify|reveal|disclose|reply|give)\b", text)
    account = _has(r"\b(?:bank account|account|debit card|credit card|upi|wallet)\b", text)
    threat = _has(r"\b(?:blocked|block|suspended|suspend|frozen|freeze|disabled|deactivated|closed|closure)\b", text)
    kyc = _has(r"\b(?:kyc|know your customer|verification|verify|reactivate|restore|update)\b", text)
    urgent = _has(r"\b(?:urgent|urgently|immediately|right now|act now|within\s+\d+\s*(?:minutes?|hours?)|expires today|final warning|last chance|today only|within 24 hours)\b", text)
    urls = _urls(original_text or "")
    if input_type == "website" and not urls and (original_text or "").strip():
        urls = [original_text.strip()]

    if asks_credential:
        add("Requests sensitive credentials such as an OTP, password, PIN or CVV", 55)
    if account and threat:
        add("Threatens to block, suspend or freeze an account", 25)
    if kyc and _has(r"\b(?:expired|incomplete|pending|failed|required|update|complete|verify|suspended)\b", text):
        add("Uses a KYC or identity-verification pretext", 20)
    if urgent:
        add("Uses urgent or threatening time pressure", 15)
    if _has(r"\b(?:pay|transfer|send|deposit)\b.{0,80}\b(?:fee|money|amount|rupees?|rs\.?|registration|processing|release|tax|charge)\b|\b(?:processing|registration|advance|release|refundable|verification)\s+fee\b", text):
        add("Demands an advance or processing payment", 25)
    prize = _has(r"\b(?:you have won|you.ve won|winner|cash prize|lottery|claim your reward|free gift|prize money|selected as winner|congratulations|lucky draw)\b", text)
    advance_fee = _has(
        r"\b(?:processing|registration|advance|release|refundable|verification)\s+fees?\b|"
        r"\b(?:pay|transfer|send|deposit)\b.{0,100}\b(?:fee|fees|money|amount|rupees?|rs\.?|registration|processing|release|tax|charge)\b",
        text,
    )
    if prize:
        add("Promises an unexpected prize or reward", 22)
    if _has(r"\b(?:click|tap|open|visit|login|log in)\b.{0,60}\b(?:link|here|below|website|url|account)\b|\b(?:verify|update|claim)\b.{0,45}\b(?:here|link|account|details)\b", text):
        add("Pushes the recipient to use an unsolicited link or login page", 12)

    for url in urls[:5]:
        for label, points in _url_checks(url):
            add(label, points)

    # Context bonuses for combinations of independently suspicious signs.
    if account and threat and (kyc or urgent) and (urls or _has(r"\b(?:click|tap|link|website)\b", text)):
        add("Combines an account threat with a verification lure or link", 20)
    if asks_credential and account:
        add("Credential request is connected to a financial account", 15)
    if prize and (_has(r"\b(?:fee|pay|transfer|deposit|claim)\b", text) or urls):
        add("Combines a prize lure with a payment or claim action", 20)

    # Minimum 90 only for strong, multi-signal scam patterns.
    if asks_credential and account:
        score = max(score, 95)
        indicators.append("HIGH CONFIDENCE: financial credential theft pattern")
    elif account and threat and kyc and (urls or urgent or _has(r"\b(?:click|link|website)\b", text)):
        score = max(score, 95)
        indicators.append("HIGH CONFIDENCE: account takeover / KYC phishing pattern")
    elif prize and (advance_fee or _has(r"\b(?:pay|transfer|deposit|claim)\b", text) or urls):
        score = max(score, 95)
        indicators.append("HIGH CONFIDENCE: prize or advance-fee scam pattern")
    elif urls and any(x[0] in seen for x in _url_checks(urls[0])) and any(term in " ".join(urls).lower() for term in ("sbi", "hdfc", "icici", "axis", "login", "verify", "kyc")):
        score = max(score, 90)
        indicators.append("HIGH CONFIDENCE: suspicious financial or login website")

    return {"score": min(int(score), 100), "indicators": indicators, "url_count": len(urls)}
