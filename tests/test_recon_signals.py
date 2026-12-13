import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import recon  # noqa: E402


class HostedBackendSignalsTest(unittest.TestCase):
    def test_service_dependencies_are_database_signals(self):
        expected = {
            "appwrite": "Appwrite",
            "node-appwrite": "Appwrite",
            "pocketbase": "PocketBase",
            "convex": "Convex",
            "@neondatabase/serverless": "Neon",
            "@planetscale/database": "PlanetScale",
        }
        for dependency, label in expected.items():
            with self.subTest(dependency=dependency):
                self.assertEqual(recon.DEP_SIGNALS[dependency], ("database", label))
