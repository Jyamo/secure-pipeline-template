DB_PATH = "app.db"

# FINDING (Gitleaks): a hardcoded payment-provider secret key.
# This is the published example key from Stripe's own documentation. It is not a real credential.
# (AWS's documented example key, AKIAIOSFODNN7EXAMPLE, is deliberately ignored by Gitleaks
# because it is a known example, so it can't be used to prove the scanner works.)
STRIPE_SECRET_KEY = "sk_test_4eC39HqLyjWDarjtT1zdp7dc"
