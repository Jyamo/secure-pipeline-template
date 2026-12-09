"""Sanity checks on the sample VEX and CSAF documents (schema-validated separately, see docs)."""
import json
import os
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


class OpenVex(unittest.TestCase):
    def test_statements_are_well_formed(self):
        vex = load("supply-chain/vex.openvex.json")
        self.assertEqual(vex["@context"], "https://openvex.dev/ns/v0.2.0")
        for st in vex["statements"]:
            self.assertIn(st["status"], {"not_affected", "affected", "fixed", "under_investigation"})
            if st["status"] == "not_affected":  # the spec requires a reason
                self.assertTrue(st.get("justification") or st.get("impact_statement"))
            self.assertTrue(st["products"])

    def test_product_is_the_published_image_digest(self):
        vex = load("supply-chain/vex.openvex.json")
        for st in vex["statements"]:
            self.assertIn("sha256%3A", st["products"][0]["@id"])


class Csaf(unittest.TestCase):
    def test_every_referenced_product_id_exists_in_the_tree(self):
        doc = load("docs/examples/csaf-advisory.json")
        known = set()

        def walk(branches):
            for b in branches:
                if "product" in b:
                    known.add(b["product"]["product_id"])
                walk(b.get("branches", []))

        walk(doc["product_tree"]["branches"])
        for vuln in doc["vulnerabilities"]:
            used = set()
            for ids in vuln["product_status"].values():
                used.update(ids)
            for rem in vuln.get("remediations", []):
                used.update(rem["product_ids"])
            self.assertTrue(used <= known, used - known)

    def test_is_labelled_as_a_sample(self):
        doc = load("docs/examples/csaf-advisory.json")
        self.assertIn("SAMPLE", doc["document"]["notes"][0]["text"])


if __name__ == "__main__":
    unittest.main()
