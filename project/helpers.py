import re


def analyze_urls(message):

    urls = re.findall(
        r'https?://[^\s]+|www\.[^\s]+',
        message.lower()
    )

    url_threats = []
    url_score = 0

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rb.gy"
    ]

    suspicious_words = [
        "login",
        "verify",
        "verification",
        "secure",
        "account",
        "kyc",
        "payment",
        "refund",
        "prize",
        "claim",
        "update"
    ]

    for url in urls:

        # HTTP instead of HTTPS
        if url.startswith("http://"):

            url_score += 15

            url_threats.append(
                "Link does not use HTTPS"
            )

        # URL shortener
        if any(shortener in url for shortener in shorteners):

            url_score += 15

            url_threats.append(
                "Uses a URL shortening service that hides the destination"
            )

        # IP address instead of domain
        if re.search(
            r'https?://(?:\d{1,3}\.){3}\d{1,3}',
            url
        ):

            url_score += 25

            url_threats.append(
                "Link uses an IP address instead of a normal domain"
            )

        # Suspicious keywords
        found_words = [
            word for word in suspicious_words
            if word in url
        ]

        if found_words:

            url_score += 10

            url_threats.append(
                "URL contains suspicious security or payment-related words"
            )

        # Excessive subdomains
        domain = re.sub(
            r'^https?://',
            '',
            url
        ).split('/')[0]

        if domain.count('.') >= 3:

            url_score += 10

            url_threats.append(
                "URL contains an unusually large number of subdomains"
            )

    return urls, min(url_score, 50), list(dict.fromkeys(url_threats))


def analyze_message(message):

    message_lower = message.lower()

    risk_score = 0
    threats = []
    categories = []

    urls, url_score, url_threats = analyze_urls(message)

    risk_score += url_score

    if urls:

        categories.append("Phishing")
        threats.extend(url_threats)

    # -------------------------
    # OTP / CREDENTIAL SCAM
    # -------------------------

    otp_words = [
        "otp",
        "one time password",
        "verification code",
        "verification otp",
        "security code"
    ]

    credential_words = [
        "password",
        "pin",
        "cvv",
        "card number",
        "login"
    ]

    if any(word in message_lower for word in otp_words):

        risk_score += 25

        threats.append(
            "Requests or mentions an OTP / verification code"
        )

        categories.append("Credential Theft")


    if any(word in message_lower for word in credential_words):

        risk_score += 20

        threats.append(
            "Requests sensitive account or payment credentials"
        )

        if "Credential Theft" not in categories:
            categories.append("Credential Theft")


    # -------------------------
    # BANKING / KYC SCAM
    # -------------------------

    banking_words = [
        "bank",
        "account",
        "kyc",
        "update kyc",
        "account blocked",
        "account suspended",
        "banking"
    ]

    if any(word in message_lower for word in banking_words):

        risk_score += 15

        threats.append(
            "Possible banking or KYC-related scam"
        )

        categories.append("Banking Scam")


    # -------------------------
    # PAYMENT SCAM
    # -------------------------

    payment_words = [
        "send money",
        "transfer money",
        "pay now",
        "make payment",
        "payment required",
        "pay immediately",
        "upi",
        "upi payment",
        "refund fee"
    ]

    if any(word in message_lower for word in payment_words):

        risk_score += 20

        threats.append(
            "Requests money or payment"
        )

        categories.append("Financial Scam")


    # -------------------------
    # PRIZE / LOTTERY SCAM
    # -------------------------

    prize_words = [
        "you won",
        "you have won",
        "lottery",
        "prize",
        "reward",
        "winner",
        "cash prize",
        "congratulations"
    ]

    if any(word in message_lower for word in prize_words):

        risk_score += 20

        threats.append(
            "Possible fake prize, lottery, or reward"
        )

        categories.append("Prize Scam")


    # -------------------------
    # JOB SCAM
    # -------------------------

    job_words = [
        "work from home",
        "job offer",
        "job vacancy",
        "easy money",
        "earn money",
        "part time job",
        "registration fee",
        "job opportunity"
    ]

    if any(word in message_lower for word in job_words):

        risk_score += 20

        threats.append(
            "Possible fraudulent job or employment offer"
        )

        categories.append("Job Scam")


    # -------------------------
    # IMPERSONATION
    # -------------------------

    impersonation_words = [
        "police",
        "income tax",
        "government",
        "customs",
        "courier",
        "rbi",
        "cyber crime",
        "legal action",
        "arrest"
    ]

    if any(word in message_lower for word in impersonation_words):

        risk_score += 15

        threats.append(
            "Possible impersonation of an authority or organization"
        )

        categories.append("Impersonation")


    # -------------------------
    # URGENCY / PRESSURE
    # -------------------------

    urgency_words = [
        "urgent",
        "immediately",
        "right now",
        "within 24 hours",
        "act now",
        "last chance",
        "do not ignore",
        "as soon as possible"
    ]

    if any(word in message_lower for word in urgency_words):

        risk_score += 15

        threats.append(
            "Uses urgency or pressure to influence the victim"
        )

        categories.append("Social Engineering")

    # -------------------------
    # LIMIT SCORE
    # -------------------------

    risk_score = min(risk_score, 100)


    # -------------------------
    # REMOVE DUPLICATE CATEGORIES
    # -------------------------

    categories = list(dict.fromkeys(categories))


    # -------------------------
    # RISK LEVEL
    # -------------------------

    if risk_score >= 75:

        risk_level = "CRITICAL"

    elif risk_score >= 50:

        risk_level = "HIGH"

    elif risk_score >= 25:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"


    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "threats": threats,
        "categories": categories
    }
def generate_explanation(risk_score, categories, threats):

    if risk_score >= 75:

        explanation = (
            "This message contains multiple strong indicators "
            "associated with digital scams. It may be attempting "
            "to obtain sensitive information, money, or access "
            "through urgency or deception."
        )

    elif risk_score >= 50:

        explanation = (
            "This message contains several suspicious indicators. "
            "The combination of the detected patterns suggests "
            "that you should verify the sender before taking action."
        )

    elif risk_score >= 25:

        explanation = (
            "This message contains some potentially suspicious "
            "patterns. It may not necessarily be a scam, but you "
            "should verify the information independently."
        )

    else:

        explanation = (
            "No major scam indicators were detected. However, "
            "automated analysis cannot guarantee that a message "
            "is completely safe."
        )

    return explanation
def generate_recommendations(categories):

    recommendations = []

    if "Credential Theft" in categories:

        recommendations.append(
            "Never share OTPs, passwords, PINs, or CVV numbers."
        )

    if "Banking Scam" in categories:

        recommendations.append(
            "Contact your bank using the official website or phone number."
        )

    if "Financial Scam" in categories:

        recommendations.append(
            "Do not transfer money until the recipient and request are independently verified."
        )

    if "Prize Scam" in categories:

        recommendations.append(
            "Do not pay fees to claim unexpected prizes or rewards."
        )

    if "Job Scam" in categories:

        recommendations.append(
            "Verify job offers directly with the company's official website."
        )

    if "Phishing" in categories:

        recommendations.append(
            "Avoid clicking suspicious links. Open the official website manually instead."
        )

    if "Impersonation" in categories:

        recommendations.append(
            "Verify the identity of the sender through an official channel."
        )

    if "Social Engineering" in categories:

        recommendations.append(
            "Do not allow urgency or threats to pressure you into making a decision."
        )

    if not recommendations:

        recommendations.append(
            "Continue to verify unexpected requests before taking action."
        )

    return recommendations
