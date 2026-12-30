"""CyberCoach rules from app.py by Kai, Yaza, Minh and Alvin. See root LICENSE."""
import re
import unicodedata

PHISHTANK_URLS: set[str] = set()

URGENCY_PHRASES = [
    "act now", "immediate action", "urgent", "expires today", "limited time",
    "account will be closed", "suspended", "verify your account", "confirm your identity",
    "unauthorized access", "unusual activity", "click here immediately", "within 24 hours",
    "within 48 hours", "your account has been", "failure to respond", "final warning",
    "last chance", "don't miss out", "act immediately", "time sensitive", "expire soon",
]

CREDENTIAL_PHRASES = [
    "password", "login", "sign in", "verify your", "confirm your",
    "update your payment", "billing information", "social security",
    "credit card", "bank account", "ssn", "routing number", "pin number",
    "security question", "one-time code", "otp", "verification code",
]

SUSPICIOUS_TLD = [
    ".xyz", ".top", ".buzz", ".click", ".link", ".info", ".tk", ".ml",
    ".ga", ".cf", ".gq", ".work", ".support", ".review", ".zip", ".mov",
]

TRUSTED_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "netflix.com",
    "facebook.com", "instagram.com", "twitter.com", "linkedin.com",
    "github.com", "dropbox.com", "adobe.com", "spotify.com",
    "usps.com", "ups.com", "fedex.com", "dhl.com", "irs.gov",
]

def extract_urls(text: str) -> list[str]:
    pattern = r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+'
    urls = re.findall(pattern, text, re.IGNORECASE)
    return [("http://" + u if u.lower().startswith("www.") else u) for u in urls]


def get_domain(url: str) -> str | None:
    try:
        from urllib.parse import urlparse
        return urlparse(url).hostname.lower().removeprefix("www.")
    except Exception:
        return None


def check_domain_mismatch(text: str, urls: list[str]) -> list[dict]:
    findings = []
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split(".")[0]
        if re.search(r"\b" + re.escape(brand) + r"\b", text, re.IGNORECASE):
            for url in urls:
                domain = get_domain(url)
                if domain and ("." + trusted + ".") in ("." + domain + "."):
                    if not (domain == trusted or domain.endswith("." + trusted)):
                        findings.append({"type": "brand_decoy", "detail": "Embedded brand domain", "severity": "high"})
                elif domain and brand not in domain:
                    findings.append({
                        "type": "domain_mismatch",
                        "detail": f'Mentions "{brand}" but links to "{domain}"',
                        "severity": "high",
                    })
    return findings


def check_suspicious_tlds(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            for tld in SUSPICIOUS_TLD:
                if domain.endswith(tld):
                    findings.append({
                        "type": "suspicious_tld",
                        "detail": f'URL uses suspicious domain extension "{tld}": {domain}',
                        "severity": "high",
                    })
    return findings


def check_urgency(text: str) -> list[dict]:
    lower = text.lower()
    found = [p for p in URGENCY_PHRASES if p in lower]
    if len(found) >= 2:
        return [{"type": "urgency", "detail": f'Multiple urgency triggers: "{found[0]}", "{found[1]}"', "severity": "high"}]
    elif len(found) == 1:
        return [{"type": "urgency", "detail": f'Urgency language detected: "{found[0]}"', "severity": "medium"}]
    return []


# Match explicit requests separately from mere mentions. Remove only the
# protective clause so an appended request is still checked.
def without_safety_reminders(text: str) -> str:
    return re.sub(
        r"\b(?:(?:will )?never|do not|don['’]t)\s+(?:send|share|give|disclose|ask for)\s+"
        r"(?:(?:your|a|the)\s+)?(?:passwords?|(?:one[- ]time |verification |security |login |access )?codes?|otp)"
        r"(?:\s+(?:or|and)\s+(?:your\s+)?(?:passwords?|(?:one[- ]time |verification |security |login |access )?codes?|otp))?\b",
        " ", text, flags=re.I)


def check_requests(text: str) -> list[dict]:
    findings = []

    def flag(kind, severity="high"):
        findings.append({"type": kind, "severity": severity, "detail": kind})

    text = re.sub(r"\b(?:never|do not|don['’]t)\s+(?:send|tell|text|give|share|forward|read|reply with|buy|pay|wire|transfer)\b", " ", text)
    request = r"\b(?:send|tell|text|give|share|forward|read|reply with)\s+"
    secret = r"(?:password|otp|(?:one[- ]time|verification|security|login|access) code)s?\b"
    if re.search(request + r"(?:(?:me|us|your|the|a|my|current|new)\s+){0,3}" + secret, text):
        flag("secret_request")
    gift = re.search(r"\bgift\s*cards?\b", text)
    if gift and re.search(r"\b(?:buy|purchase|get|pick up)\b[^.!?\n]{0,45}\bgift\s*cards?\b", text):
        flag("gift_purchase")
    if gift and re.search(request + r"[^.!?\n]{0,55}\b(?:codes?|pins?|numbers?|photos?|pictures?)\b", text):
        flag("gift_transfer")
    if re.search(r"\b(?:send|wire|transfer)\s+(?:(?:me|us|some|the)\s+){0,2}(?:money|funds|cash|crypto|\$[0-9])", text):
        flag("money_request", "medium")
    if re.search(r"\b(?:prize|lottery|winnings|sweepstakes|jackpot)\b", text) and re.search(
            r"\b(?:pay|deposit|send|wire)\b[^.!?\n]{0,48}(?:\b(?:fees?|taxes?|shipping|deposit)\b|\$[0-9])", text):
        flag("advance_fee")
    return findings


# Require multiple cues within a short passage. No matching text is sent to models.
CONTEXT_RULES = {
    "collection_link": (r"\b(?:tolls?|peajes?|redelivery|re-delivery|parcel|package|postage|envío)\b",
                        r"fees?|charge|pay|penalt|unpaid|cobro|multa|cargo",
                        r"\blink\b|https?://|sms|enlace|text message"),
    "work_deposit": (r"\b(?:jobs?|tasks?|work|gig|commissions?|earnings|wages|recruiter|salary)\b",
                     r"deposit|top up|t0p up|unlock|release|prepay|pay first",
                     r"crypto|usdt|bitcoin|wallet|release|withdraw|unlock"),
    "coerced_payment": (r"arrest|jail|investigator|police|federal|tax officer|arresto|government",
                         r"crypto|cripto|prepaid|gift card|bitcoin|wallet|wire transfer"),
    "remote_support": (r"remote access|screen shar|share (?:my|your) screen|virus|infected|computer locked",
                       r"bank|support|technician|call|phone|pop.up|verification"),
    "macro_request": (r"enable (?:content|macros?)|allow macros?", r"invoice|debt|payment|refund|attachment"),
    "refund_return": (r"overpa(?:id|yment)|refund", r"ship|send back|return cash|cash back|wire back"),
    "investment_pitch": (r"guaranteed|risk.free|double (?:the|your|my)", r"profits?|returns?|invest|trading"),
    "social_payment": (r"online|dating|never met|before we (?:can )?meet",
                       r"wire transfer|send cash|gift cards?|crypto|money transfer"),
    "pin_request": (r"\bpin\b", r"asks? for|wants?|reply|send|text me|give me|share with"),
    "review_needed": (r"invoice|attachment|transaction|subscription|charge|delivery attempt|job|benefits",
                      r"attached|review|reschedule|was (?:this|that)|renewal|offer|interested|part.time|confirm"),
}


def context_findings(text: str) -> list[dict]:
    # Overlapping windows bound the distance between unrelated cues.
    result = []
    windows = [text[i:i+240] for i in range(0, len(text), 120)]
    for kind, patterns in CONTEXT_RULES.items():
        matches = [w for w in windows if all(re.search(p, w) for p in patterns)]
        if not matches:
            continue
        if kind == "remote_support" and not any(
                re.search(r"virus|infected|locked|bank|verification|password|payment", w)
                for w in matches):
            # A scheduled support call alone cannot establish impersonation.
            kind = "review_needed"
        result.append({"type": kind, "detail": kind,
                       "severity": "medium" if kind == "review_needed" else "high"})
    return result


def check_credential_asks(text: str) -> list[dict]:
    lower = text.lower()
    found = [p for p in CREDENTIAL_PHRASES if p in lower]
    if found:
        labels = ", ".join(f'"{f}"' for f in found[:3])
        return [{"type": "credential_ask", "detail": f"Asks for sensitive info: {labels}", "severity": "high"}]
    return []


def check_sender_spoofing(text: str) -> list[dict]:
    findings = []
    from_match = re.search(r'from:?\s*(.+?)[\n<]', text, re.IGNORECASE)
    email_match = re.search(r'[\w.-]+@[\w.-]+\.\w+', text)
    if from_match and email_match:
        display_name = from_match.group(1).lower()
        email_domain = email_match.group(0).split("@")[1].lower()
        for trusted in TRUSTED_DOMAINS:
            brand = trusted.split(".")[0]
            if brand in display_name and brand not in email_domain:
                findings.append({
                    "type": "sender_spoof",
                    "detail": f'Sender claims to be "{brand}" but email domain is "{email_domain}"',
                    "severity": "high",
                })
    return findings


def check_homoglyphs(urls: list[str]) -> list[dict]:
    findings = []
    homoglyph_map = {"0": "o", "1": "l", "rn": "m", "vv": "w"}
    for url in urls:
        domain = get_domain(url)
        if domain:
            for trusted in TRUSTED_DOMAINS:
                brand = trusted.split(".")[0]
                if brand not in domain:
                    for fake, real in homoglyph_map.items():
                        variation = brand.replace(real, fake)
                        if variation in domain:
                            findings.append({
                                "type": "homoglyph",
                                "detail": f'URL "{domain}" looks like "{trusted}" but uses character substitution',
                                "severity": "high",
                            })
    return findings


SHORTENED_URL_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bl.ink", "lnkd.in", "rb.gy", "shorturl.at",
    "tiny.cc", "v.gd", "qr.ae", "cutt.ly",
]


def check_shortened_urls(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain and domain in SHORTENED_URL_DOMAINS:
            findings.append({
                "type": "shortened_url",
                "detail": f'Uses URL shortener "{domain}" to hide the real destination',
                "severity": "medium",
            })
    return findings


def check_ip_urls(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
            findings.append({
                "type": "ip_address_url",
                "detail": f'URL uses raw IP address ({domain}) instead of a domain name',
                "severity": "high",
            })
    return findings


def check_excessive_subdomains(urls: list[str]) -> list[dict]:
    findings = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            parts = domain.split(".")
            if len(parts) >= 4 and not all(part.isdigit() for part in parts):
                findings.append({
                    "type": "excessive_subdomains",
                    "detail": f'URL has suspicious number of subdomains: {domain}',
                    "severity": "medium",
                })
    return findings


def check_phishtank(urls: list[str]) -> list[dict]:
    """Check URLs against PhishTank's known phishing database."""
    if not PHISHTANK_URLS:
        return []
    findings = []
    for url in urls:
        normalized = url.lower().rstrip("/")
        if normalized in PHISHTANK_URLS:
            domain = get_domain(url) or url
            findings.append({
                "type": "phishtank_match",
                "detail": f'URL "{domain}" is a CONFIRMED phishing site (PhishTank database)',
                "severity": "high",
            })
    return findings


def run_heuristics(text: str) -> dict:
    request_text = without_safety_reminders(unicodedata.normalize("NFKC", text).casefold())
    urls = extract_urls(text)
    findings = (
        check_phishtank(urls)
        + check_domain_mismatch(text, urls)
        + check_suspicious_tlds(urls)
        + check_urgency(text)
        + check_credential_asks(request_text)
        + check_requests(request_text)
        + context_findings(request_text)
        + check_sender_spoofing(text)
        + check_homoglyphs(urls)
        + check_shortened_urls(urls)
        + check_ip_urls(urls)
        + check_excessive_subdomains(urls)
    )
    # deduplicate
    seen = set()
    unique = []
    for f in findings:
        key = f"{f['type']}:{f['detail']}"
        if key not in seen:
            seen.add(key)
            unique.append(f)

    score = sum(3 if f["severity"] == "high" else 2 if f["severity"] == "medium" else 1 for f in unique)
    # Direct secret disclosure and upfront prize fees merit a strong warning alone.
    if any(f["type"] in {"secret_request", "advance_fee", "gift_transfer", "brand_decoy",
                         "collection_link", "work_deposit", "coerced_payment", "macro_request",
                         "refund_return", "pin_request", "remote_support"} for f in unique):
        score = max(6, score)
    return {"findings": unique, "score": score, "urls": urls}


# ============================================================
# PII REDACTION
# ============================================================
NAME_EXCLUSION_WORDS = {
    "account", "admin", "administrator", "billing", "bank", "care", "center",
    "customer", "department", "desk", "help", "manager", "office", "payment",
    "security", "service", "services", "support", "system", "team", "verification",
}


def is_likely_person_name(candidate: str) -> bool:
    cleaned = candidate.strip().strip('"').strip("'")
    if not cleaned or "[" in cleaned:
        return False

    parts = re.findall(r"[A-Za-z][A-Za-z'-]*", cleaned)
    if not 1 <= len(parts) <= 3:
        return False

    lowered = {part.lower() for part in parts}
    if lowered & NAME_EXCLUSION_WORDS:
        return False

    return all(part[0].isupper() for part in parts)


def redact_contextual_names(text: str, redactions: list[dict]) -> str:
    """Redact likely personal names only when they appear in name-like contexts."""

    def replace_group(pattern: re.Pattern[str], group_index: int, current_text: str) -> str:
        def replacer(match: re.Match[str]) -> str:
            candidate = match.group(group_index).strip()
            if not is_likely_person_name(candidate):
                return match.group(0)
            redactions.append({"type": "name", "original": candidate})
            start, end = match.span(group_index)
            prefix = match.group(0)[:start - match.start()]
            suffix = match.group(0)[end - match.start():]
            return f"{prefix}[NAME REDACTED]{suffix}"

        return pattern.sub(replacer, current_text)

    patterns = [
        re.compile(r'(?mi)^((?:from|to|cc|bcc|reply-to|sender)\s*:\s*)([^<\n]+?)(?=(?:\s*<)|\s*$)'),
        re.compile(r'(?mi)\b((?:dear|hi|hello|hey)\s+)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})(?=(?:\s*[,!]|$))'),
        re.compile(r'(?mi)\b((?:my name is|i am|this is)\s+)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})\b'),
        re.compile(r'(?mi)^((?:thanks|thank you|regards|best|best regards|sincerely|cheers)[,!]?\s*\n\s*)([A-Z][a-z]+(?:[\s-][A-Z][a-z]+){0,2})\b'),
    ]

    redacted = text
    for pattern in patterns:
        redacted = replace_group(pattern, 2, redacted)
    return redacted


def redact_pii(text: str) -> tuple[str, list[dict]]:
    redacted = text
    redactions = []

    # Emails
    for match in re.finditer(r'[\w.-]+@[\w.-]+\.\w+', redacted):
        redactions.append({"type": "email", "original": match.group()})
    redacted = re.sub(r'[\w.-]+@[\w.-]+\.\w+', '[EMAIL REDACTED]', redacted)

    # Phone numbers
    phone_pattern = r'(\+?1?[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}'
    for match in re.finditer(phone_pattern, redacted):
        redactions.append({"type": "phone", "original": match.group()})
    redacted = re.sub(phone_pattern, '[PHONE REDACTED]', redacted)

    # SSN
    ssn_pattern = r'\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b'
    for match in re.finditer(ssn_pattern, redacted):
        redactions.append({"type": "ssn", "original": match.group()})
    redacted = re.sub(ssn_pattern, '[SSN REDACTED]', redacted)

    # Credit cards
    cc_pattern = r'\b\d{4}[-.\s]?\d{4}[-.\s]?\d{4}[-.\s]?\d{4}\b'
    for match in re.finditer(cc_pattern, redacted):
        redactions.append({"type": "credit_card", "original": match.group()})
    redacted = re.sub(cc_pattern, '[CARD REDACTED]', redacted)

    # Names in greetings, headers, and sign-offs
    redacted = redact_contextual_names(redacted, redactions)

    return redacted, redactions
