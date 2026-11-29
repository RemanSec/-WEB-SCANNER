import ipaddress
import json
import os
import socket
import sqlite3
import time
from urllib.parse import urlparse

from flask import Flask, abort, jsonify, render_template, request

from scanner import Scanner

app = Flask(__name__)
DB_PATH = "webscan.db"
ALLOW_PUBLIC = os.environ.get("ALLOW_PUBLIC", "0") == "1"
COOLDOWN_SECONDS = 8
last_scan_time = {}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            score INTEGER,
            grade TEXT,
            result TEXT
        )""")
    conn.commit()
    conn.close()


init_db()


@app.after_request
def add_security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


def validate_target(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "Enter a full address such as http://127.0.0.1:5001"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parsed.hostname, port)
    except socket.gaierror:
        return False, "Could not resolve that host name."
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_loopback and (ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return False, "That kind of address is not allowed."
        if not ALLOW_PUBLIC and not (ip.is_private or ip.is_loopback):
            return False, (
                "Public websites are disabled. By default this scanner only tests "
                "localhost and private-network addresses. Set ALLOW_PUBLIC=1 on your "
                "own computer to test a public site that you own.")
    return True, ""


def load_scan(scan_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    return row


@app.route("/")
def index():
    conn = get_db()
    history = conn.execute(
        "SELECT id, target, created_at, score, grade FROM scans ORDER BY id DESC LIMIT 10"
    ).fetchall()
    conn.close()
    return render_template("index.html", history=history)


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not data.get("authorized"):
        return jsonify({"error": "Please confirm that you own this site or have written permission to test it."}), 400
    if url and "://" not in url:
        url = "http://" + url
    ok, message = validate_target(url)
    if not ok:
        return jsonify({"error": message}), 400

    visitor = request.remote_addr or "unknown"
    now = time.time()
    if now - last_scan_time.get(visitor, 0) < COOLDOWN_SECONDS:
        return jsonify({"error": "Please wait a few seconds between scans."}), 429
    last_scan_time[visitor] = now

    try:
        result = Scanner(url).scan()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "The scan failed unexpectedly. Check that the target is running."}), 500

    conn = get_db()
    cur = conn.execute(
        "INSERT INTO scans (target, score, grade, result) VALUES (?, ?, ?, ?)",
        (url, result["score"], result["grade"], json.dumps(result)))
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()
    return jsonify({"id": scan_id})


@app.route("/report/<int:scan_id>")
def report(scan_id):
    row = load_scan(scan_id)
    return render_template(
        "report.html", scan=json.loads(row["result"]),
        created_at=row["created_at"], scan_id=scan_id)


@app.route("/api/report/<int:scan_id>.json")
def report_json(scan_id):
    return jsonify(json.loads(load_scan(scan_id)["result"]))


if __name__ == "__main__":
    app.run(debug=True, port=5000)