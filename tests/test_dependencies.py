import os, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "passport"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
from rest import VAPApplication

class TestDependencies(unittest.TestCase):
    def setUp(self):
        self.app = VAPApplication()
        self.app.store.register_agent({"id": "agent.muse", "name": "Muse",
                                       "provider": "test", "status": "active"})
    def tearDown(self):
        self.app.close()
    def _submit(self, task_id, **extra):
        payload = {"agent_id": "agent.muse", "task_id": task_id, "summary": "done"}
        payload.update(extra)
        return self.app.dispatch("POST", "/v1/results", {}, payload)
    def test_roof_year_flow(self):
        code, _ = self._submit("task-roof-extract", inputs=["roof_year"])
        self.assertEqual(code, 201)
        code, body = self._submit("task-underwrite", depends_on=["task-roof-extract"],
                                  inputs=["roof_year", "address"])
        self.assertEqual(code, 201, body)
        self.assertEqual(body["depends_on"], ["task-roof-extract"])
        code, body = self.app.dispatch("GET", "/v1/dependencies/task-roof-extract", {}, {})
        self.assertEqual(code, 200, body)
        self.assertEqual(body["inputs"], ["roof_year"])
        self.assertEqual([d["task_id"] for d in body["downstream"]], ["task-underwrite"])
        code, body = self.app.dispatch("GET", "/v1/dependencies/task-underwrite", {}, {})
        self.assertEqual(body["depends_on"], ["task-roof-extract"])
        self.assertEqual(body["downstream"], [])
        code, body = self.app.dispatch("GET", "/v1/dependencies", {"field": ["roof_year"]}, {})
        self.assertEqual(code, 200)
        self.assertEqual({t["task_id"] for t in body["tasks"]},
                         {"task-roof-extract", "task-underwrite"})
    def test_backward_compatible_no_fields(self):
        code, body = self._submit("task-plain")
        self.assertEqual(code, 201)
        self.assertEqual(body["depends_on"], []); self.assertEqual(body["inputs"], [])
        code, body = self.app.dispatch("GET", "/v1/dependencies/task-plain", {}, {})
        self.assertEqual(code, 200); self.assertEqual(body["downstream_count"], 0)
    def test_validation(self):
        for extra in ({"depends_on": "task-x"}, {"inputs": [123]},
                      {"inputs": ["x"] * 51}, {"depends_on": [""]},
                      {"inputs": ["y" * 81]}, {"depends_on": ["task-self"]}):
            tid = "task-self" if extra.get("depends_on") == ["task-self"] else "task-bad"
            code, _ = self._submit(tid, **extra)
            self.assertEqual(code, 400, extra)
    def test_unknown_404_and_field_required(self):
        code, _ = self.app.dispatch("GET", "/v1/dependencies/task-nope", {}, {})
        self.assertEqual(code, 404)
        code, _ = self.app.dispatch("GET", "/v1/dependencies", {}, {})
        self.assertEqual(code, 400)
        code, body = self.app.dispatch("GET", "/v1/dependencies", {"field": ["nope"]}, {})
        self.assertEqual(code, 200); self.assertEqual(body["count"], 0)

if __name__ == "__main__":
    unittest.main()
