import re

def preprocess_text(text):
    return re.sub(r"\s+", " ", text.lower()).strip()
