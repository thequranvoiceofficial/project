import os
from openai import OpenAI


def get_ai_analysis(message, risk_score, categories, threats):

    api_key = os.environ.get("OPENAI_API_KEY")

    # If no API key is configured, use a fallback explanation.
    if not api_key:
        return generate_fallback(
            risk_score,
            categories,
            threats
        )

    try:

        client = OpenAI(api_key=api_key)

        prompt = f"""
You are a cybersecurity scam-analysis assistant.

Analyze this message:

MESSAGE:
{message}

RULE-BASED RISK SCORE:
{risk_score}/100

DETECTED CATEGORIES:
{", ".join(categories) if categories else "None"}

DETECTED INDICATORS:
{", ".join(threats) if threats else "None"}

Provide a concise security assessment.

Use exactly these sections:

SCAM TYPE:
EXPLANATION:
CONFIDENCE:
RECOMMENDATION:

Do not claim that the message is definitely a scam.
Do not request passwords, OTPs, PINs, CVVs, or other sensitive information.
"""

        response = client.responses.create(
            model="gpt-4o-mini",
            input=prompt
        )

        return response.output_text

    except Exception:

        # AI failure must not break ScamShield.
        return generate_fallback(
            risk_score,
            categories,
            threats
        )


def generate_fallback(risk_score, categories, threats):

    if categories:

        scam_type = ", ".join(categories)

        explanation = (
            "The message contains indicators associated with "
            "potential digital scams. The detected patterns should "
            "be treated cautiously, especially when the message "
            "requests money, credentials, or immediate action."
        )

    else:

        scam_type = "No obvious scam type detected"

        explanation = (
            "No major scam indicators were detected by the "
            "current detection engine."
        )

    if risk_score >= 75:
        confidence = "High"
    elif risk_score >= 50:
        confidence = "Medium"
    else:
        confidence = "Low"

    recommendation = (
        "Do not share sensitive information or send money. "
        "Verify the sender independently using an official "
        "website or trusted contact method."
    )

    return f"""SCAM TYPE:
{scam_type}

EXPLANATION:
{explanation}

CONFIDENCE:
{confidence}

RECOMMENDATION:
{recommendation}
"""
