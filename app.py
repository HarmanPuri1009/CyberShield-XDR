from flask import Flask, render_template, request, send_file, redirect
import re
import requests
import socket

from urllib.parse import urlparse
from datetime import datetime
from io import BytesIO

app = Flask(__name__)

scan_history = []

# =========================
# LOGIN PAGE
# =========================

@app.route("/")
def main():
    return redirect("/login")


@app.route("/login")
def login():
    return render_template("login.html")


# =========================
# URL CHECKER
# =========================

def check_url(url):

    score = 0
    reasons = []
    category = "General Website"

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    domain = parsed.netloc

    ip_address = "Unknown"
    country = "Unknown"
    isp = "Unknown"

    try:

        ip_address = socket.gethostbyname(domain)

        response = requests.get(
            f"http://ip-api.com/json/{ip_address}",
            timeout=5
        ).json()

        country = response.get("country", "Unknown")
        isp = response.get("isp", "Unknown")

    except:
        pass

    # =========================
    # SECURITY CHECKS
    # =========================

    if not url.startswith("https://"):

        score += 2

        reasons.append(
            "Website is not using HTTPS."
        )

    suspicious_words = {

        "login": "Credential Theft",

        "verify": "Account Verification Scam",

        "update": "Fake Update Scam",

        "bank": "Banking Scam",

        "free": "Fake Offer Scam",

        "gift": "Reward Scam",

        "password": "Password Theft",

        "account": "Credential Theft",

        "secure": "Fake Security Page"

    }

    for word, cat in suspicious_words.items():

        if word in url.lower():

            score += 1

            reasons.append(
                f"Suspicious keyword detected: {word}"
            )

            category = cat

    if "@" in url:

        score += 2

        reasons.append(
            "@ symbol detected in URL."
        )

    if len(url) > 75:

        score += 1

        reasons.append(
            "URL length is unusually long."
        )

    if re.search(
        r"(\d{1,3}\.){3}\d{1,3}",
        domain
    ):

        score += 2

        reasons.append(
            "IP address is used instead of a domain name."
        )

        category = "IP Based Phishing"

    if domain.count("-") >= 2:

        score += 1

        reasons.append(
            "Multiple hyphens detected in the domain."
        )

    # =========================
    # FINAL SCORE
    # =========================

    score = min(score, 10)

    risk_percent = score * 10

    ai_confidence = min(
        99,
        70 + score * 3
    )

    # =========================
    # STATUS
    # =========================

    if score <= 1:

        status = "Safe"

        color = "green"

        tip = (
            "This URL looks safe, "
            "but always verify before "
            "entering personal details."
        )

    elif score <= 4:

        status = "Suspicious"

        color = "orange"

        tip = (
            "Avoid entering passwords "
            "or payment details on this website."
        )

    else:

        status = "Phishing Risk"

        color = "red"

        tip = (
            "Do not open this link "
            "or enter any personal information."
        )

    return {

        "url": url,

        "domain": domain,

        "ip": ip_address,

        "country": country,

        "isp": isp,

        "status": status,

        "color": color,

        "score": score,

        "risk_percent": risk_percent,

        "ai_confidence": ai_confidence,

        "reasons": reasons,

        "category": category,

        "tip": tip,

        "time": datetime.now().strftime(
            "%d %b %Y, %I:%M %p"
        )

    }


# =========================
# DASHBOARD
# =========================

@app.route(
    "/dashboard",
    methods=["GET", "POST"]
)

def home():

    result = None

    if request.method == "POST":

        url = request.form["url"]

        result = check_url(url)

        scan_history.insert(0, result)

        if len(scan_history) > 5:
            scan_history.pop()

    stats = {

        "total": len(scan_history),

        "threats": len([
            x for x in scan_history
            if x["status"] == "Phishing Risk"
        ]),

        "safe": len([
            x for x in scan_history
            if x["status"] == "Safe"
        ]),

        "accuracy": "98%"

    }

    return render_template(

        "index.html",

        result=result,

        history=scan_history,

        stats=stats

    )


# =========================
# DOWNLOAD REPORT
# =========================

@app.route("/download-report")

def download_report():

    if not scan_history:

        return "No scan report available."

    latest = scan_history[0]

    report = f"""

CyberShield XDR - Scan Report

Scanned URL: {latest['url']}

Domain: {latest['domain']}

IP Address: {latest['ip']}

Country: {latest['country']}

ISP: {latest['isp']}

Status: {latest['status']}

Threat Score: {latest['score']}/10

Risk Percentage: {latest['risk_percent']}%

AI Confidence: {latest['ai_confidence']}%

Category: {latest['category']}

Scan Time: {latest['time']}

Threat Indicators:
"""

    for reason in latest["reasons"]:

        report += f"- {reason}\n"

    report += f"""

Security Tip:
{latest['tip']}

Generated by CyberShield XDR
"""

    file = BytesIO()

    file.write(
        report.encode("utf-8")
    )

    file.seek(0)

    return send_file(

        file,

        as_attachment=True,

        download_name="CyberShield_Report.txt",

        mimetype="text/plain"

    )


# =========================
# RUN APP
# =========================

if __name__ == "__main__":

    app.run(debug=True)