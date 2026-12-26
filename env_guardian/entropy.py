from collections import Counter
import math

PLACEHOLDER_HINTS = (
    "changeme",
    "change_me",
    "your_",
    "example",
    "placeholder",
    "replace_me",
    "localhost",
    "http://",
    "https://",
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy_secret(value: str, min_length: int = 16, threshold: float = 3.7) -> bool:
    if len(value) < min_length:
        return False
    lowered = value.lower()
    if any(hint in lowered for hint in PLACEHOLDER_HINTS):
        return False
    return shannon_entropy(value) >= threshold