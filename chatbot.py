import json
import os
import re


BASE_DIR = os.path.dirname(__file__)
KB_PATH = os.path.join(BASE_DIR, "chatbot_knowledge.json")


def _load_knowledge():
    with open(KB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _tokenize(text: str):
    return re.findall(r"[a-z0-9]+", text.lower())


def get_chat_reply(message: str):
    """
    Lightweight retrieval chatbot:
    - scores intents by keyword overlap
    - returns best answer or fallback
    """
    knowledge = _load_knowledge()
    msg_tokens = set(_tokenize(message))
    best = None
    best_score = 0

    for item in knowledge:
        keywords = set()
        for kw in item.get("keywords", []):
            keywords.update(_tokenize(kw))
        score = len(msg_tokens.intersection(keywords))
        if score > best_score:
            best_score = score
            best = item

    if not best or best_score == 0:
        return {
            "intent": "fallback",
            "confidence": 0.0,
            "reply": (
                "I can help with phishing checks, suspicious links, sender validation, "
                "password safety, and secure email habits. Try asking: "
                "'How do I detect phishing?'"
            ),
        }

    confidence = min(1.0, best_score / 4.0)
    return {
        "intent": best["intent"],
        "confidence": round(confidence, 2),
        "reply": best["reply"],
    }
