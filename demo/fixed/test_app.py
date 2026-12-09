"""Shows the fix works: an injection payload no longer returns other users' rows.
Run from this folder:  python3 -m unittest -v
"""
import os
import sqlite3
import tempfile
from contextlib import closing
import unittest

_db = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["DB_PATH"] = _db

import app  # noqa: E402


class FixedApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with closing(sqlite3.connect(_db)) as db:
            db.execute("CREATE TABLE users (id INTEGER, name TEXT)")
            db.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob")])
            db.commit()
        cls.client = app.app.test_client()

    def test_normal_lookup_works(self):
        self.assertEqual(self.client.get("/user?name=alice").json, {"users": [[1, "alice"]]})

    def test_sql_injection_payload_returns_nothing(self):
        # With string-formatted SQL this payload would return BOTH users.
        self.assertEqual(self.client.get("/user", query_string={"name": "' OR '1'='1"}).json, {"users": []})

    def test_health(self):
        self.assertEqual(self.client.get("/health").json, {"status": "ok"})


if __name__ == "__main__":
    unittest.main()
