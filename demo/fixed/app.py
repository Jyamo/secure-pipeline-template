"""The fixed version of demo/vulnerable. Same behaviour, no findings."""
import sqlite3
from contextlib import closing

from flask import Flask, request

import config

app = Flask(__name__)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/user")
def get_user():
    name = request.args.get("name", "")
    # FIX (was SQL injection): the value is sent as a parameter, never spliced into the SQL text,
    # so input like  ' OR '1'='1  is just a (non-matching) name.
    with closing(sqlite3.connect(config.DB_PATH)) as db:
        rows = db.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()
    return {"users": rows}
