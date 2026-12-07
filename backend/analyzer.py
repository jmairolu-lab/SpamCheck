"""
PhishGuard analyzer - simple phishing checks with hand-written rules.

The result keeps the keys used by the app: risk, score, reasons and advice.
"""
import re
from ipaddress import ip_address
from urllib.parse import urlparse

# Tune all scoring weights here.
WEIGHTS = {
    "urgency": 6,
    "secret_request": 30,
    "account_threat": 24,
    "unexpected_reward": 20,
    "legal_threat": 35,
    "money_request": 12,
    "link_request": 8,
    "upi_refund": 22,
    "electricity_disconnect": 22,
    "job_fee": 25,
    "kyc_threat": 20,
    "sim_block": 22,
    "fake_bank_alert": 20,
    "courier_customs": 26,
    "tax_refund": 22,
    "mostly_uppercase": 5,
    "link_sensitive_request": 10,
    "ip_address": 30,
    "shortener": 20,
    "hidden_host": 25,
    "http": 10,
    "many_subdomains": 15,
    "punycode": 25,
    "risky_tld": 15,
    "many_hyphens": 10,
    "many_digits": 8,
    "long_url": 8,
    "risky_url_word": 8,
    "brand_impersonation": 35,
    "malformed_link": 20,
    "low_score_floor": 5,
}

RISK_THRESHOLDS = {"high": 40, "cautious": 20}

# Each text rule has a name, pattern, and plain-English reason.
TEXT_RULES = [
    ("urgency", r"\b(urgent|urgently|immediately|act now|final notice|last chance|within \d+ ?(hours|hrs|minutes|mins)|expires? (today|soon)|suspended|deactivated|blocked)\b",
     "Uses urgent or pressuring language"),
    ("secret_request", r"(?<!not )(?<!never )(?<!n't )(?<!don't )\b(enter|type|submit|provide|send|reply with|tell us|share)\b.{0,45}\b(password|passcode|otp|one[- ]time password|cvv|card number|pin|verification code|aadhaar|aadhar|pan number)\b",
     "Asks you to enter or share a password, OTP, payment PIN or identity detail"),
    ("account_threat", r"\b(account|bank account|card|wallet)\b.{0,45}\b(will be|has been|is|gets?)\s*(blocked|suspended|closed|deactivated|locked)\b|\b(block|suspend|deactivate|lock)\w*\b.{0,30}\b(account|bank account|card|wallet)\b",
     "Threatens to block or suspend an account"),
    ("unexpected_reward", r"\b(prize|winner|won|lottery|lucky draw|giveaway|free gift|claim your reward|cashback offer)\b",
     "Promises an unexpected prize or reward"),
    ("legal_threat", r"\b(arrest|arrested|police|cbi|narcotics|warrant|legal action|court notice|customs officer|cyber ?crime)\b",
     "Uses fear of police or legal action"),
    ("money_request", r"\b(pay|send|transfer|deposit)\b.{0,35}\b(fine|customs (fee|charge)|registration fee|security deposit|processing fee|delivery fee)\b",
     "Asks for an unusual fee or deposit"),
    ("link_request", r"\b(click|tap|open|visit|log ?in|sign ?in)\b.{0,40}\b(link|here|below|account|website|site)\b",
     "Pushes you to open a link"),
    ("upi_refund", r"\b(upi|refund|cashback)\b.{0,65}\b(pin|collect request|approve|accept|scan (the )?qr|claim|link)\b|\b(pin|collect request|approve|accept|scan (the )?qr)\b.{0,65}\b(upi|refund|cashback)\b",
     "Uses a UPI refund or cashback to ask you to approve a payment"),
    ("electricity_disconnect", r"\b(electricity|power) (bill|connection|supply)\b.{0,70}\b(disconnect|cut off|stop|suspend|pay now|overdue)\b|\b(disconnect|cut off)\b.{0,50}\b(electricity|power)\b",
     "Threatens to disconnect electricity unless you act"),
    ("job_fee", r"\b(job|work from home|remote work|employment)\b.{0,75}\b(registration fee|security deposit|training fee|processing fee|pay|deposit)\b|\b(registration fee|security deposit|training fee)\b.{0,75}\b(job|work from home|employment)\b",
     "A job offer asks for an upfront fee or deposit"),
    ("kyc_threat", r"\bkyc\b.{0,55}\b(update|expire|blocked|suspend|verify|complete|link|urgent)\b|\b(update|complete|verify)\b.{0,35}\bkyc\b",
     "Uses a KYC update to pressure you"),
    ("sim_block", r"\b(sim|mobile number|phone number)\b.{0,45}\b(block|blocked|suspend|suspended|deactivat|stop working)\w*\b|\b(block|blocke|suspend|deactivat)\w*\b.{0,35}\b(sim|mobile number)\b",
     "Threatens to block your SIM or mobile number"),
    ("fake_bank_alert", r"\b(bank|account|card)\b.{0,55}\b(unusual|suspicious|unauthori[sz]ed|pending verification|locked|blocked)\b.{0,55}\b(click|verify|update|link|confirm)\b",
     "Uses a bank-security alert to push you to a link"),
    ("courier_customs", r"\b(parcel|package|courier|delivery|customs)\b.{0,60}\b(held|on hold|customs|fee|charge|pay|release)\b|\b(customs|courier)\b.{0,50}\b(fee|charge|pay|held|release)\b",
     "Claims a parcel is held and asks for a fee or action"),
    ("tax_refund", r"\b(income tax|tax department|itr)\b.{0,70}\b(claim|release|update bank|bank details|verify|link|click)\b|\btax refund\b.{0,70}\b(claim|update bank|bank details|verify|link|click)\b|\b(claim|release|update bank|bank details|verify|link|click)\b.{0,70}\b(income tax|tax department|itr)\b",
     "Uses a tax refund to request a claim or bank-detail update"),
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly", "s.id", "t.ly",
}
RISKY_TLDS = {
    "xyz", "top", "click", "icu", "tk", "ml", "ga", "cf", "gq", "buzz", "live",
    "online", "site", "vip", "work", "support", "rest", "cyou", "monster", "link",
}
URL_WORDS = {
    "login", "signin", "verify", "verification", "secure", "update", "account",
    "bank", "confirm", "kyc", "wallet", "free", "claim", "reward", "refund",
    "suspend", "unlock", "password",
}
BRANDS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in", "goo.gl"},
    "amazon": {"amazon.com", "amazon.in", "amzn.in", "amzn.to"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "flipkart": {"flipkart.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in"},
    "indiapost": {"indiapost.gov.in"},
}
TWO_PART_SUFFIXES = {
    "co.in", "gov.in", "org.in", "ac.in", "nic.in", "net.in", "co.uk",
    "com.au", "com.br", "co.za",
}

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
BARE_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|info|xyz|top|click|link|co|me|ly|gl|app|"
    r"online|site|live|icu|vip|tk|ml|ga|cf|gq|cc|ws|buzz|shop|store|cyou|work)\b"
    r"(?:/[^\s<>\"']*)?", re.I)


def extract_urls(text):
    found = [u.rstrip(".,;:!?)\"'") for u in URL_RE.findall(text)]
    covered = " ".join(found).lower()
    for match in BARE_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?)\"'")
        if url.lower() not in covered:
            found.append(url)
    seen, out = set(), []
    for url in found:
        if url.lower() not in seen:
            seen.add(url.lower())
            out.append(url)
    return out[:5]


def levenshtein(a, b):
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (char_a != char_b),
            ))
        previous = current
    return previous[-1]


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def analyze_url(raw):
    """Return weighted warning reasons for one URL."""
    hits = []
    url = raw if re.match(r"https?://", raw, re.I) else "http://" + raw
    explicit_http = raw.lower().startswith("http://")
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return [(WEIGHTS["malformed_link"], "Contains a link that is badly formed")]
    if not host:
        return hits
    path_query = (parsed.path + "?" + parsed.query).lower()

    try:
        ip_address(host)
        return [(WEIGHTS["ip_address"], "Link uses an IP address instead of a website name")]
    except ValueError:
        pass

    domain = registered_domain(host)
    labels = host.split(".")
    subdomain_count = max(0, len(labels) - len(domain.split(".")))

    if domain in SHORTENERS:
        hits.append((WEIGHTS["shortener"], "Link is shortened, so the real website is hidden"))
    if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
        hits.append((WEIGHTS["hidden_host"], "Link contains '@' which can hide the real website"))
    if explicit_http:
        hits.append((WEIGHTS["http"], "Link does not use secure HTTPS"))
    if subdomain_count > 2:
        hits.append((WEIGHTS["many_subdomains"], "Link has too many subdomains"))
    if "xn--" in host:
        hits.append((WEIGHTS["punycode"], "Link uses look-alike characters (punycode)"))
    if labels[-1] in RISKY_TLDS:
        hits.append((WEIGHTS["risky_tld"], "Link ends with a domain type often used in scams"))
    if host.count("-") >= 2:
        hits.append((WEIGHTS["many_hyphens"], "Link has many hyphens in the website name"))
    if sum(char.isdigit() for char in host) >= 4:
        hits.append((WEIGHTS["many_digits"], "Link has many numbers in the website name"))
    if len(url) > 75:
        hits.append((WEIGHTS["long_url"], "Link is unusually long"))

    words = sorted(word for word in URL_WORDS if word in host or word in path_query)
    if words:
        hits.append((WEIGHTS["risky_url_word"], "Link contains risky words like '%s'" % words[0]))

    for brand, official_domains in BRANDS.items():
        if domain in official_domains:
            continue
        tokens = re.split(r"[.\-_]", host)
        if brand in host.replace("-", "").replace(".", "") and len(brand) >= 4:
            hits.append((
                WEIGHTS["brand_impersonation"],
                "Link pretends to be '%s' but is not its official website" % brand,
            ))
            break
        if any(
            len(token) >= 5 and 0 < levenshtein(token, brand) <= 1 and len(brand) >= 5
            for token in tokens
        ):
            hits.append((
                WEIGHTS["brand_impersonation"],
                "Link name looks like a fake copy of '%s'" % brand,
            ))
            break
    return hits


def analyze(message):
    text = (message or "").strip()
    reasons = []
    score = 0
    secret_request_found = False

    for key, pattern, reason in TEXT_RULES:
        if re.search(pattern, text, re.I):
            score += WEIGHTS[key]
            reasons.append(reason)
            if key == "secret_request":
                secret_request_found = True

    letters = [char for char in text if char.isalpha()]
    if len(letters) > 25 and sum(char.isupper() for char in letters) / len(letters) > 0.6:
        score += WEIGHTS["mostly_uppercase"]
        reasons.append("Written mostly in capital letters to create panic")

    urls = extract_urls(text)
    worst = []
    for url in urls:
        hits = analyze_url(url)
        if sum(weight for weight, _ in hits) > sum(weight for weight, _ in worst):
            worst = hits
    for weight, reason in worst:
        score += weight
        reasons.append(reason)

    if urls and secret_request_found:
        score += WEIGHTS["link_sensitive_request"]
        reasons.append("Combines a link with a request for your details or money")

    score = min(100, score)
    if score >= RISK_THRESHOLDS["high"]:
        risk = "High risk"
        advice = (
            "Do not tap links or share any information. Verify the claim using the "
            "organisation's official app or contact details, and report it to 1930 "
            "or cybercrime.gov.in if you lost money."
        )
    elif score >= RISK_THRESHOLDS["cautious"]:
        risk = "Be cautious"
        advice = (
            "Pause before responding. Check the sender and confirm the message "
            "through an official channel before clicking anything."
        )
    else:
        risk = "Low signals"
        advice = (
            "No strong warning signs were found. Still check the sender carefully "
            "before sharing information or opening links."
        )
        if not reasons:
            reasons = ["No common scam phrases or suspicious link features were detected"]
        if score == 0:
            score = WEIGHTS["low_score_floor"]

    return {
        "risk": risk,
        "score": score,
        "reasons": reasons,
        "advice": advice,
        "links_found": len(urls),
    }
