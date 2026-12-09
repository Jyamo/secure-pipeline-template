"""DELIBERATELY VULNERABLE demo app. Do not deploy. See README.md in this folder."""
import sqlite3

from flask import Flask, request

import config

app = Flask(__name__)


@app.get("/user")
def get_user():
    name = request.args.get("name", "")
    db = sqlite3.connect(config.DB_PATH)
    # FINDING (Semgrep): user input is formatted straight into SQL -> SQL injection.
    # Fix: db.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    rows = db.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
    return {"users": rows}


if __name__ == "__main__":
    app.run(host="0.0.0.0")
