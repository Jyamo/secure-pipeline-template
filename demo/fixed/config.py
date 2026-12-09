import os

DB_PATH = os.environ.get("DB_PATH", "app.db")

# FIX (was a hardcoded key): read from the environment. In a real deployment the platform injects
# it from a secret store, so it never lives in the repo or the image.
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY")
