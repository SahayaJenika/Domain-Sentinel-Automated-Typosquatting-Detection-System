import re
import Levenshtein

# 1. Configuration: Add more brands to this list as needed
TRUSTED_DOMAINS = ["google.com", "paypal.com", "amazon.com", "apple.com", "microsoft.com", "netflix.com"]

SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "banking"]

# Character replacement map (Visual Lookalikes)
LOOKALIKES = {'0': 'o', '1': 'l', 'l': '1', 'o': '0', '5': 's', 's': '5'}

def clean_domain(url):
    """Extracts the core domain from a URL."""
    url = url.lower().replace("https://", "").replace("http://", "").replace("www.", "")
    return url.split('/')[0]

def analyze_domain(input_url):
    domain = clean_domain(input_url)
    risk_score = 0
    reasons = []

    # Check for exact match
    if domain in TRUSTED_DOMAINS:
        return "SAFE", "This is an official trusted domain."

    for trusted in TRUSTED_DOMAINS:
        # 1. Similarity Check (Levenshtein Distance)
        # Distance of 1 or 2 usually indicates a typo (e.g., gooogle vs google)
        distance = Levenshtein.distance(domain, trusted)
        
        if distance == 0:
            return "SAFE", "Matches trusted domain."
        elif distance <= 2:
            risk_score += 70
            reasons.append(f"High similarity to '{trusted}' (Typo detected)")

        # 2. Character Replacement (Homoglyphs)
        normalized_domain = "".join([LOOKALIKES.get(c, c) for c in domain])
        if normalized_domain == trusted:
            risk_score += 80
            reasons.append(f"Visual lookalike of '{trusted}' (e.g., '1' for 'l')")

    # 3. Keyword Detection
    for word in SUSPICIOUS_KEYWORDS:
        if word in domain:
            risk_score += 30
            reasons.append(f"Contains suspicious keyword: '{word}'")

    # 4. TLD check (Generic Check for .xyz, .top, etc. often used in phishing)
    if domain.endswith(('.xyz', '.top', '.work', '.click')):
        risk_score += 20
        reasons.append("Uses a high-risk Top-Level Domain (TLD)")

    # Final Classification
    if risk_score >= 70:
        return "MALICIOUS", " | ".join(reasons)
    elif risk_score >= 30:
        return "SUSPICIOUS", " | ".join(reasons)
    else:
        return "SAFE", "No immediate threats detected."

# --- Simple CLI Interface ---
if __name__ == "__main__":
    print("--- Domain Lookalike Detector ---")
    test_url = input("Enter a URL to check: ")
    status, reason = analyze_domain(test_url)
    
    print(f"\nResult: [{status}]")
    print(f"Reason: {reason}")