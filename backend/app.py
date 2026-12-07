"""PhishGuard backend (Flask). Run:  python app.py"""
from flask import Flask, jsonify, request
from analyzer import analyze

app = Flask(__name__)
MAX_LEN = 2000


@app.after_request
def add_cors(resp):
    # lets the Expo web app / phone call this server
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.route("/analyze", methods=["POST", "OPTIONS"])
def analyze_route():
    if request.method == "OPTIONS":
        return ("", 204)
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify(error="Please send a message or link."), 400
    return jsonify(analyze(message[:MAX_LEN]))


if __name__ == "__main__":
    # 0.0.0.0 lets your phone (same Wi-Fi) reach the laptop
    app.run(host="0.0.0.0", port=8000, debug=False)
