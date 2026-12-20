import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk", "python"))
from vap import validate, make

class TestVap(unittest.TestCase):
    def test_offer_ok(self):
        m = make("task.offer", "agent.client", "agent.worker",
                 task={"id": "task-001", "action": "translate", "input": "Hello world"})
        self.assertEqual(validate(m), [])
    def test_bad_protocol(self):
        m = make("ping", "agent.a", "agent.b"); m["protocol"] = "XXX"
        self.assertTrue(validate(m))
    def test_offer_without_task(self):
        m = make("task.offer", "agent.a", "agent.b")
        self.assertTrue(validate(m))
    def test_result_ok(self):
        m = make("task.result", "agent.worker", "agent.client",
                 result={"output": "Uloseta emuta"})
        self.assertEqual(validate(m), [])
    def test_bad_address(self):
        m = make("ping", "jonas", "agent.b")
        self.assertTrue(validate(m))

if __name__ == "__main__":
    unittest.main()
