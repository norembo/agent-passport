import importlib.util, pathlib, unittest
_spec = importlib.util.spec_from_file_location(
    "innovations", pathlib.Path(__file__).resolve().parents[1] / "passport" / "innovations.py")
_mod = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_mod)
insurance_premium = _mod.insurance_premium
credit_limit = _mod.credit_limit
route_task = _mod.route_task
inherited_score = _mod.inherited_score
team_score = _mod.team_score
public_revocation = _mod.public_revocation
class TestInnovations(unittest.TestCase):
    def test_premium_cheaper_with_score(self):
        self.assertLess(insurance_premium(90, 10, 10000), insurance_premium(60, 10, 10000))
        self.assertIsNone(insurance_premium(90, 1, 10000))
    def test_credit(self):
        self.assertEqual(credit_limit(50, 0), 0); self.assertGreater(credit_limit(80, 8), 0)
    def test_route(self):
        self.assertEqual(route_task([("a", 90, 5), ("b", 70, 2), ("c", 40, 1)], 60), "b")
    def test_inherit_team_revocation(self):
        self.assertEqual(inherited_score(80), 65.0)
        self.assertLess(team_score([90, 50]), 70)
        self.assertTrue(public_revocation("agent.x", "fraud", "2026-12-21")["public"])
if __name__ == "__main__": unittest.main()
