"""Safe worker client: handlers are registered locally, never received remotely."""
import threading
import time
import uuid
from datetime import datetime, timezone
from vap import sign_ed25519


class Worker:
    def __init__(self, app, worker_id, name, capabilities, handlers=None, lease_seconds=300, private_key=None, public_key=None):
        self.app = app
        self.worker_id = worker_id
        self.name = name
        self.capabilities = list(capabilities)
        self.handlers = dict(handlers or {})
        self.lease_seconds = lease_seconds
        self.private_key = private_key
        self.public_key = public_key
        self._stop = threading.Event()
        self._thread = None

    def register(self):
        agent = {"id": self.worker_id, "name": self.name, "version": "1.1.0",
                 "capabilities": self.capabilities, "protocol_versions": ["1.0"],
                 "public_key": self.public_key, "status": "active", "availability": "online",
                 "trust_level": "unverified", "worker": True}
        status, body = self.app.dispatch("POST", "/v1/workers", {}, {"worker": agent})
        if status != 201:
            raise RuntimeError(body)
        return body["worker"]

    def _signed(self, type_, **fields):
        body = {"worker_id": self.worker_id, **fields}
        if self.private_key:
            envelope = {"protocol": "VAP", "version": "1.0",
                "message_id": "msg-" + uuid.uuid4().hex, "type": type_,
                "from": self.worker_id, "to": "agent.velora",
                "nonce": uuid.uuid4().hex,
                "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                **fields}
            body["auth"] = sign_ed25519(envelope, self.private_key)
        return body

    def run_once(self):
        for action in self.capabilities:
            status, body = self.app.dispatch("POST", "/v1/tasks/claim", {},
                                             self._signed("worker.claim", action=action, lease_seconds=self.lease_seconds))
            if status != 200 or not body.get("task"):
                continue
            task = body["task"]
            handler = self.handlers.get(task["action"])
            if handler is None:
                self.fail(task["id"], {"code": "unknown_action", "message": "no local handler"})
                return task
            self.app.dispatch("POST", f"/v1/workers/{self.worker_id}/heartbeat", {},
                              self._signed("worker.heartbeat", task_id=task["id"], lease_seconds=self.lease_seconds, status="running", detail=None))
            try:
                result = handler(dict(task))
            except Exception as exc:
                self.fail(task["id"], {"code": "internal_error", "message": str(exc)})
            else:
                self.complete(task["id"], result)
            return task
        return None

    def complete(self, task_id, result):
        return self.app.dispatch("POST", f"/v1/tasks/{task_id}/complete", {},
                                 self._signed("worker.complete", task_id=task_id, result=result))

    def fail(self, task_id, error):
        return self.app.dispatch("POST", f"/v1/tasks/{task_id}/fail", {},
                                 self._signed("worker.fail", task_id=task_id, error=error))

    def start(self, interval=1.0):
        self.register()
        self._stop.clear()
        def loop():
            while not self._stop.is_set():
                self.run_once()
                self._stop.wait(interval)
        self._thread = threading.Thread(target=loop, name=self.worker_id, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
