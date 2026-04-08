import email
import json
import re
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

def load_whitelist():
    try:
        with open("app/whitelist.json", "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {
            "exactMatching": {
                "domain": [],
                "url": [],
                "mail": [],
                "ip": []
            }
        }

def extract_urls(text):
    return re.findall(r'https?://[^\s<>"\']+', text)

def extract_emails(text):
    return re.findall(r'[\w\.-]+@[\w\.-]+\.\w+', text)

def extract_ips(text):
    return re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)

def extract_domains_from_urls(urls):
    domains = []
    for url in urls:
        try:
            domain = urlparse(url).netloc.lower()
            if domain:
                domains.append(domain)
        except:
            pass
    return domains

def is_whitelisted(value, value_type, whitelist):
    exact = whitelist.get("exactMatching", {})
    allowed = exact.get(value_type, [])
    return value.lower() in [v.lower() for v in allowed]

def score_email(subject, body, urls, domains):
    score = 0
    reasons = []
    suspicious_words = [
        "urgent", "verify", "password", "suspended",
        "click now", "login", "confirm", "security alert"
    ]
    full_text = f"{subject} {body}".lower()
    for word in suspicious_words:
        if word in full_text:
            score += 15
            reasons.append(f"Suspicious keyword found: {word}")

    if len(urls) >= 3:
        score += 20
        reasons.append("Too many links in email")
    shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co"]
    for domain in domains:
        if any(short in domain for short in shorteners):
            score += 25
            reasons.append(f"Shortened URL detected: {domain}")

    for url in urls:
        if re.search(r'https?://(?:\d{1,3}\.){3}\d{1,3}', url):
            score += 25
            reasons.append("IP-based URL detected")
    if score >= 50:
        verdict = "Malicious"
    elif score >= 20:
        verdict = "Suspicious"
    else:
        verdict = "Safe"
    return score, verdict, reasons

#main analysis functions

def analyze_email_text(email_text, wsl=None):
    whitelist = load_whitelist()
    lines = email_text.strip().splitlines()
    subject = ""
    body_lines = lines
    if lines and lines[0].lower().startswith("subject:"):
        subject = lines[0][8:].strip()
        body_lines = lines[1:]
    body = "\n".join(body_lines).strip()
    if wsl:
        wsl.emit_info("Started text email analysis")
    urls = extract_urls(body)
    emails_found = extract_emails(body)
    ips = extract_ips(body)
    domains = extract_domains_from_urls(urls)
    filtered_urls = [u for u in urls if not is_whitelisted(u, "url", whitelist)]
    filtered_emails = [e for e in emails_found if not is_whitelisted(e, "mail", whitelist)]
    filtered_ips = [ip for ip in ips if not is_whitelisted(ip, "ip", whitelist)]
    filtered_domains = [d for d in domains if not is_whitelisted(d, "domain", whitelist)]
    score, verdict, reasons = score_email(subject, body, filtered_urls, filtered_domains)

    if wsl:
        wsl.emit_info(f"Analysis completed with verdict: {verdict}")
    return {
        "subject": subject,
        "body": body,
        "urls": filtered_urls,
        "emails": filtered_emails,
        "ips": filtered_ips,
        "domains": filtered_domains,
        "score": score,
        "verdict": verdict,
        "reasons": reasons
    }

def analyze_eml_bytes(file_bytes, wsl=None):
    whitelist = load_whitelist()
    if wsl:
        wsl.emit_info("Started EML file analysis")
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)
    subject = msg.get("subject", "")
    from_field = msg.get("from", "")
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", errors="ignore")
                except:
                    pass
    else:
        try:
            body = msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", errors="ignore")
        except:
            body = ""

    urls = extract_urls(body)
    emails_found = extract_emails(body)
    ips = extract_ips(body)
    domains = extract_domains_from_urls(urls)
    filtered_urls = [u for u in urls if not is_whitelisted(u, "url", whitelist)]
    filtered_emails = [e for e in emails_found if not is_whitelisted(e, "mail", whitelist)]
    filtered_ips = [ip for ip in ips if not is_whitelisted(ip, "ip", whitelist)]
    filtered_domains = [d for d in domains if not is_whitelisted(d, "domain", whitelist)]
    score, verdict, reasons = score_email(subject, body, filtered_urls, filtered_domains)
    if wsl:
        wsl.emit_info(f"Analysis completed with verdict: {verdict}")
    return {
        "from": from_field,
        "subject": subject,
        "body": body,
        "urls": filtered_urls,
        "emails": filtered_emails,
        "ips": filtered_ips,
        "domains": filtered_domains,
        "score": score,
        "verdict": verdict,
        "reasons": reasons
    }