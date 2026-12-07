from flask import Flask, jsonify, render_template, request

from scorer import score_url

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "اكتب رابط أول"}), 400
    deep = bool(data.get("deep"))
    return jsonify(score_url(url, deep=deep))


if __name__ == "__main__":
    app.run(debug=True)