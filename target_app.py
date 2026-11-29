"""A deliberately vulnerable practice site. Run it ONLY on your own computer."""
import sqlite3

from flask import Flask, Response, make_response, request

app = Flask(__name__)

HOME = """<!doctype html>
<html>
<head><title>Practice Site (intentionally insecure)</title></head>
<body>
  <h1>Practice Site</h1>
  <p>
    <a href="/user?id=1">View user 1</a> |
    <a href="/user?id=2">View user 2</a>
  </p>
  <form action="/search" method="get">
    <input type="text" name="q" value="test">
    <button type="submit">Search</button>
  </form>
  <form action="/login" method="post">
    <input type="text" name="username">
    <input type="password" name="password">
    <button type="submit">Log in</button>
  </form>
</body>
</html>"""


@app.route("/")
def home():
    resp = make_response(HOME)
    resp.set_cookie("sessionid", "abc123")  # no HttpOnly, no SameSite
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # BUG: user input is placed into HTML without escaping (reflected XSS)
    return "<html><body><h2>Results for: " + q + "</h2></body></html>"


@app.route("/user")
def user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE users (id INTEGER, name TEXT);"
        "INSERT INTO users VALUES (1, 'alice');"
        "INSERT INTO users VALUES (2, 'bob');")
    try:
        # BUG: the query is built by joining strings (SQL injection)
        rows = conn.execute("SELECT name FROM users WHERE id = '" + uid + "'").fetchall()
    except sqlite3.Error as exc:
        # BUG: raw database errors are shown to the visitor
        return "<html><body>sqlite3.OperationalError: " + str(exc) + "</body></html>"
    name = rows[0][0] if rows else "not found"
    return "<html><body><h2>User: " + name + "</h2></body></html>"


@app.route("/login", methods=["POST"])
def login():
    return "<html><body>Login failed</body></html>"


@app.route("/.env")
def env_file():
    # BUG: a secrets file is publicly readable (these values are fake)
    return Response("SECRET_KEY=demo-not-a-real-secret\nDB_PASSWORD=demo-password\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run(port=5001)