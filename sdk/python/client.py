"""HTTP client for connecting external agents to a VELORA VAP server."""
import base64
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

try:
    from .vap import make, make_agent_registration, sign_ed25519
except ImportError:  # support PYTHONPATH=sdk/python
    from vap import make, make_agent_registration, sign_ed25519


class VAPClient:
    """Small synchronous REST client; private keys stay on the agent's machine."""

    def __init__(self, base_url, agent_id, private_key, enrollment_token=None, timeout=20):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.private_key = private_key
        self.enrollment_token = enrollment_token
        self.timeout = timeout

    def _request(self, method, path, body=None, enrollment=False, extra_headers=None):
        headers = {"Accept": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if enrollment:
            if not self.enrollment_token:
                raise ValueError("enrollment_token is required for registration")
            headers["Authorization"] = "Bearer " + self.enrollment_token
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                return response.status, json.loads(raw.decode("utf-8")) if raw else {}
        except HTTPError as exc:
            raw = exc.read()
            try:
                detail = json.loads(raw.decode("utf-8"))
            except Exception:
                detail = {"message": raw.decode("utf-8", errors="replace")}
            raise RuntimeError("VELORA HTTP %s: %s" % (exc.code, detail)) from exc
        except URLError as exc:
            raise RuntimeError("VELORA connection failed: %s" % exc.reason) from exc

    def _signed(self, message_type, **fields):
        envelope = make(message_type, self.agent_id, "agent.velora", **fields)
        return sign_ed25519(envelope, self.private_key)

    def register_agent(self, agent):
        agent = dict(agent)
        agent["id"] = self.agent_id
        proof = make_agent_registration(agent, self.private_key)
        _, response = self._request("POST", "/v1/agents",
                                    {"agent": agent, "message": proof}, enrollment=True)
        return response["agent"]

    def register_worker(self, worker):
        worker = dict(worker)
        worker["id"] = self.agent_id
        worker["worker"] = True
        proof = make_agent_registration(worker, self.private_key)
        _, response = self._request("POST", "/v1/workers",
                                    {"worker": worker, "message": proof}, enrollment=True)
        return response["worker"]

    def discover_agents(self, capability=None, availability=None):
        params = {}
        if capability:
            params["capability"] = capability
        if availability:
            params["availability"] = availability
        path = "/v1/agents" + (("?" + urlencode(params)) if params else "")
        _, response = self._request("GET", path)
        return response["agents"]

    def publish_task(self, task):
        task = dict(task)
        task.setdefault("created_by", self.agent_id)
        envelope = self._signed("task.publish", task=task)
        _, response = self._request("POST", "/v1/tasks",
                                    {"task": task, "message": envelope})
        return response["task"]

    def read_auth_header(self, resource, resource_id):
        """Build the signed header required for private registry reads."""
        envelope = self._signed("resource.read", resource=resource,
                                resource_id=resource_id)
        encoded = base64.b64encode(
            json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return {"X-VELORA-Auth": encoded}

    def list_tasks(self, status=None):
        path = "/v1/tasks" + (("?" + urlencode({"status": status})) if status else "")
        _, response = self._request("GET", path, extra_headers=self.read_auth_header("tasks", "*"))
        return response["tasks"]

    def get_task(self, task_id):
        _, response = self._request("GET", "/v1/tasks/" + task_id,
                                    extra_headers=self.read_auth_header("task", task_id))
        return response["task"]

    def task_history(self, task_id):
        _, response = self._request("GET", "/v1/tasks/" + task_id + "/history",
                                    extra_headers=self.read_auth_header("task_history", task_id))
        return response["events"]

    def agent_task_history(self, agent_id=None):
        target = agent_id or self.agent_id
        if target != self.agent_id:
            raise ValueError("agents may read only their own task history")
        _, response = self._request("GET", "/v1/agents/" + target + "/tasks",
                                    extra_headers=self.read_auth_header("agent_tasks", target))
        return response["tasks"]

    def claim_task(self, action, lease_seconds=300):
        body = {"worker_id": self.agent_id, "action": action, "lease_seconds": lease_seconds}
        body["auth"] = self._signed("worker.claim", action=action, lease_seconds=lease_seconds)
        status, response = self._request("POST", "/v1/tasks/claim", body)
        return response.get("task") if status == 200 else None

    def heartbeat(self, task_id, lease_seconds=300, status="running", detail=None):
        fields = {"task_id": task_id, "lease_seconds": lease_seconds,
                  "status": status, "detail": detail}
        body = {"worker_id": self.agent_id, **fields}
        body["auth"] = self._signed("worker.heartbeat", **fields)
        _, response = self._request("POST", "/v1/workers/%s/heartbeat" % self.agent_id, body)
        return response

    def complete_task(self, task_id, result):
        fields = {"task_id": task_id, "result": result}
        body = {"worker_id": self.agent_id, **fields}
        body["auth"] = self._signed("worker.complete", **fields)
        _, response = self._request("POST", "/v1/tasks/%s/complete" % task_id, body)
        return response["task"]

    def fail_task(self, task_id, error):
        fields = {"task_id": task_id, "error": error}
        body = {"worker_id": self.agent_id, **fields}
        body["auth"] = self._signed("worker.fail", **fields)
        _, response = self._request("POST", "/v1/tasks/%s/fail" % task_id, body)
        return response["task"]

    def run_once(self, handlers, lease_seconds=300):
        """Claim one matching task and run only a locally registered handler."""
        for action, handler in handlers.items():
            task = self.claim_task(action, lease_seconds)
            if task is None:
                continue
            self.heartbeat(task["id"], lease_seconds)
            try:
                result = handler(dict(task))
            except Exception as exc:
                self.fail_task(task["id"], {"code": "internal_error", "message": str(exc)})
            else:
                self.complete_task(task["id"], result)
            return task
        return None
