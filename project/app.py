from flask import Flask, render_template, request
from cs50 import SQL
from helpers import analyze_message, generate_explanation, generate_recommendations
from ai import get_ai_analysis

app = Flask(__name__)

db = SQL("sqlite:///scamshield.db")


@app.route("/", methods=["GET", "POST"])
def index():

    if request.method == "POST":

        message = request.form.get("message")

        if not message:
            return render_template(
                "index.html",
                error="Please enter a message to analyze."
            )

        analysis = analyze_message(message)

        risk_score = analysis["risk_score"]
        risk_level = analysis["risk_level"]
        threats = analysis["threats"]
        categories = analysis["categories"]
        explanation = generate_explanation(risk_score, categories, threats)

        recommendations = generate_recommendations(categories)

        ai_analysis = get_ai_analysis(message, risk_score, categories, threats)

        analysis_id = db.execute(
         """
         INSERT INTO analyses
         (message, risk_score, risk_level, categories, ai_analysis)
         VALUES (?, ?, ?, ?, ?)
         """,
         message,
         risk_score,
         risk_level,
         ", ".join(categories),
         ai_analysis)

        for threat in threats:
            db.execute(
                """
                INSERT INTO detections
                (analysis_id, threat)
                VALUES (?, ?)
                """,
                analysis_id,
                threat
            )

        return render_template(
        "result.html",
        message=message,
        risk_score=risk_score,
        risk_level=risk_level,
        threats=threats,
        categories=categories,
        explanation=explanation,
        recommendations=recommendations,
        ai_analysis=ai_analysis)
    return render_template("index.html")


@app.route("/history")
def history():

    analyses = db.execute(
        """
        SELECT *
        FROM analyses
        ORDER BY created_at DESC
        """
    )

    total = db.execute(
        """
        SELECT COUNT(*) AS count
        FROM analyses
        """
    )[0]["count"]

    high_risk = db.execute(
        """
        SELECT COUNT(*) AS count
        FROM analyses
        WHERE risk_score >= 50
        """
    )[0]["count"]

    critical = db.execute(
        """
        SELECT COUNT(*) AS count
        FROM analyses
        WHERE risk_score >= 75
        """
    )[0]["count"]

    return render_template(
        "history.html",
        analyses=analyses,
        total=total,
        high_risk=high_risk,
        critical=critical
    )

@app.route("/report/<int:analysis_id>")
def report(analysis_id):

    analysis = db.execute(
        """
        SELECT *
        FROM analyses
        WHERE id = ?
        """,
        analysis_id
    )

    if not analysis:
        return "Analysis not found", 404

    detections = db.execute(
        """
        SELECT threat
        FROM detections
        WHERE analysis_id = ?
        """,
        analysis_id
    )

    threats = [
        detection["threat"]
        for detection in detections
    ]

    return render_template(
        "report.html",
        analysis=analysis[0],
        threats=threats
    )

if __name__ == "__main__":
    app.run(debug=True)
