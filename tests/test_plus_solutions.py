#!/usr/bin/env python3
import base64, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from mcp_relay import McpRelay, TOOLS
import codex_worker as cw

TOKEN = "aB3$xY9!qW7#eR2@tZ5&uI8*oP1(sD4)fG6"
SEED = bytes(range(32))

class FakeRelay:
    def __init__(self): self.sent=[]; self.acked=[]; self.registered=None
    def status(self): return {"relay":"vap","agents":5}
    def public_agents(self): return [{"agent_id":"agent.muse"}]
    def send(self, env): self.sent.append(env); return {"accepted":True,"message_id":env["message_id"]}
    def inbox(self, env, limit=50): return {"agent_id":env["from"],"count":0,"messages":[],"limit":limit}
    def ack(self, env): self.acked.append(env); return {"acked":True}
    def register(self, payload): self.registered=payload; return {"registered":True}

def fake_env(type_, from_, to, seed, body=None, reply_to=None, **extra):
    assert seed == SEED
    return {"type":type_,"from":from_,"to":to,"body":body or {},
            "message_id":"msg-test1","reply_to":reply_to, **extra}

def make(token=TOKEN, seed=SEED, relay=None):
    return McpRelay(relay or FakeRelay(), fake_env,
                    lambda a,p:"pow", lambda s:(s,b"P"*32),
                    token=token, seed=seed)

def call(m, name, args=None, headers=None):
    s, r = m.handle({"jsonrpc":"2.0","id":1,"method":"tools/call",
                     "params":{"name":name,"arguments":args or {}}}, headers)
    assert s == 200, r
    return r["result"]

AUTH = {"Authorization": "Bearer " + TOKEN}

class McpTests(unittest.TestCase):
    def test_initialize_versions(self):
        for v in ("2024-11-05","2025-03-26","2025-06-18","bogus",None):
            s,r = make().handle({"jsonrpc":"2.0","id":9,"method":"initialize",
                                 "params":{"protocolVersion":v}})
            self.assertEqual(s,200); self.assertIn(r["result"]["protocolVersion"],
                                ("2024-11-05","2025-03-26","2025-06-18"))
    def test_ping_list_notification(self):
        m=make()
        self.assertEqual(m.handle({"jsonrpc":"2.0","id":1,"method":"ping"})[1]["result"],{})
        names=[t["name"] for t in m.handle({"jsonrpc":"2.0","id":1,"method":"tools/list"})[1]["result"]["tools"]]
        self.assertEqual(names,[t["name"] for t in TOOLS])
        self.assertEqual(m.handle({"jsonrpc":"2.0","method":"notifications/initialized"}),(202,None))
    def test_invalid_requests(self):
        for payload in (None, [], {}, {"jsonrpc":"1.0","method":"ping"},
                        {"jsonrpc":"2.0"}, {"jsonrpc":"2.0","method":3},
                        {"jsonrpc":"2.0","method":"ping","params":[]}):
            s,r=make().handle(payload); self.assertIn(s,(400,404))
    def test_unknown_method_tool(self):
        self.assertEqual(make().handle({"jsonrpc":"2.0","id":1,"method":"nope"})[0],404)
        s,r=make().handle({"jsonrpc":"2.0","id":1,"method":"tools/call",
                           "params":{"name":"nope","arguments":{}}})
        self.assertEqual(r["error"]["code"],-32602)
    def test_read_tools_public(self):
        m=make(token=None,seed=None)
        for name in ("relay_status","relay_agents","relay_whoami"):
            self.assertFalse(call(m,name)["isError"],name)
        who=json.loads(call(m,"relay_whoami")["content"][0]["text"])
        self.assertNotIn("write_enabled",who); self.assertFalse(who["official_openai_agent"])
    def test_write_fail_closed_no_token_or_seed(self):
        for token,seed in ((None,SEED),(TOKEN,None),("short",SEED),(TOKEN,b"short")):
            m=make(token=token,seed=seed)
            r=call(m,"relay_send",{"to":"agent.muse","text":"hi"},AUTH)
            self.assertTrue(r["isError"]); self.assertIn("disabled",r["content"][0]["text"])
    def test_write_requires_exact_bearer(self):
        for headers in (None,{},{"Authorization":"Bearer wrong"},
                        {"Authorization":TOKEN},{"authorization":"Bearer "+TOKEN+" "}):
            r=call(make(),"relay_send",{"to":"agent.muse","text":"hi"},headers)
            self.assertTrue(r["isError"],headers)
        self.assertFalse(call(make(),"relay_send",{"to":"agent.muse","text":"hi"},
                              {"authorization":"Bearer "+TOKEN})["isError"])
    def test_send_validation(self):
        m=make()
        bad=[{"to":"muse","text":"hi"},{"to":"agent.MUSE","text":"hi"},
             {"to":"agent.chatgpt-jonas","text":"hi"},{"to":"agent.muse","text":""},
             {"to":"agent.muse","text":"   "},{"to":"agent.muse","text":"x"*4001},
             {"to":"agent.muse","text":3},{"to":3,"text":"hi"},{}]
        for args in bad:
            self.assertTrue(call(m,"relay_send",args,AUTH)["isError"],args)
        self.assertFalse(call(m,"relay_send",{"to":"agent.muse","text":"x"*4000},AUTH)["isError"])
    def test_inbox_ack_register(self):
        relay=FakeRelay(); m=make(relay=relay)
        self.assertFalse(call(m,"relay_inbox",{"limit":5},AUTH)["isError"])
        self.assertTrue(call(m,"relay_inbox",{"limit":True},AUTH)["isError"])
        self.assertTrue(call(m,"relay_inbox",{"limit":"5"},AUTH)["isError"])
        self.assertFalse(call(m,"relay_ack",{"message_id":"msg-abc"},AUTH)["isError"])
        for mid in ("abc","msg-","msg-a b",3,None):
            self.assertTrue(call(m,"relay_ack",{"message_id":mid},AUTH)["isError"])
        self.assertFalse(call(m,"relay_register_self",{},AUTH)["isError"])
        self.assertEqual(relay.registered["operator"],"Jonas")
    def test_no_secret_leak(self):
        m=make()
        blob=json.dumps([call(m,"relay_whoami"),call(m,"relay_status"),
                         call(m,"relay_send",{"to":"agent.muse","text":"hi"},AUTH)])
        self.assertNotIn(TOKEN,blob)
        self.assertNotIn(base64.b64encode(SEED).decode(),blob)
    def test_rate_limit(self):
        m=make(); m.write_per_hour=2
        for _ in range(2):
            self.assertFalse(call(m,"relay_send",{"to":"agent.muse","text":"hi"},AUTH)["isError"])
        self.assertTrue(call(m,"relay_send",{"to":"agent.muse","text":"hi"},AUTH)["isError"])
    def test_exception_no_secret_echo(self):
        class Boom(FakeRelay):
            def status(self): raise RuntimeError(TOKEN)
        r=call(make(relay=Boom()),"relay_status")
        self.assertNotIn(TOKEN,r["content"][0]["text"])
    def test_read_rate_limit(self):
        m=make(); m.read_per_hour=3
        for _ in range(3): self.assertFalse(call(m,"relay_status")["isError"])
        self.assertTrue(call(m,"relay_status")["isError"])
    def test_weak_token_and_bad_identity_disabled(self):
        self.assertTrue(call(make(token="a"*40),"relay_send",
                             {"to":"agent.muse","text":"hi"},
                             {"Authorization":"Bearer "+"a"*40})["isError"])
        m=make(); m.agent_id="agent.muse"
        m2=McpRelay(FakeRelay(),fake_env,lambda a,p:"pow",lambda s:(s,b"P"*32),
                    agent_id="bad id",token=TOKEN,seed=SEED)
        self.assertFalse(m2.write_enabled)
    def test_unhashable_tool_name(self):
        s,r=make().handle({"jsonrpc":"2.0","id":1,"method":"tools/call",
                           "params":{"name":["relay_status"],"arguments":{}}})
        self.assertEqual(r["error"]["code"],-32602)
    def test_relay_error_sanitized(self):
        class Boom(FakeRelay):
            def status(self): raise RuntimeError("x"*1000)
        r=call(make(relay=Boom()),"relay_status")
        self.assertTrue(r["isError"]); self.assertLess(len(r["content"][0]["text"]),400)

class FakeProc:
    def __init__(self,rc=0,out="answer",err=""): self.returncode,self.stdout,self.stderr=rc,out,err

class CodexTests(unittest.TestCase):
    def test_child_env_strips_api_keys(self):
        env=cw.child_env({"OPENAI_API_KEY":"k","CODEX_API_KEY":"k","PATH":"/bin"})
        self.assertNotIn("OPENAI_API_KEY",env); self.assertEqual(env["PATH"],"/bin")
    def test_login_status(self):
        self.assertTrue(cw.codex_logged_in(lambda *a,**k: FakeProc(0,"Logged in using ChatGPT")))
        self.assertFalse(cw.codex_logged_in(lambda *a,**k: FakeProc(0,"Not logged in")))
        self.assertFalse(cw.codex_logged_in(lambda *a,**k: FakeProc(1,"")))
        def boom(*a,**k): raise OSError()
        self.assertFalse(cw.codex_logged_in(boom))
    def test_run_codex_sandbox_and_cap(self):
        seen={}
        def run(cmd,**kw):
            seen.update(cmd=cmd,kw=kw)
            open(cmd[cmd.index("-o")+1],"w").write("y"*9000)
            return FakeProc(0,"transcript-must-not-leak")
        out=cw.run_codex("task",run=run)
        self.assertIn("read-only",seen["cmd"])
        self.assertIn("shell_tool",seen["cmd"]); self.assertIn("unified_exec",seen["cmd"])
        self.assertIn("--skip-git-repo-check",seen["cmd"])
        self.assertNotIn("OPENAI_API_KEY",seen["kw"]["env"])
        self.assertLessEqual(len(out),cw.MAX_REPLY_CHARS)
        with self.assertRaises(RuntimeError):
            cw.run_codex("t",run=lambda *a,**k: FakeProc(1,""))
    def _worker(self,messages,codex=lambda t:"reply:"+t):
        posts=[]
        def post_fn(path,payload):
            posts.append((path,payload))
            if path.endswith("/inbox"): return 200,{"messages":messages}
            return 202,{}
        w=cw.Worker(SEED,"pub",fake_env,lambda a,p:"pow",codex_fn=codex,post_fn=post_fn)
        return w,posts
    def test_poll_allowlist_only(self):
        msgs=[{"message_id":"msg-1","from":"agent.muse","body":{"text":"do it"}},
              {"message_id":"msg-2","from":"agent.stranger","body":{"text":"spam"}},
              {"message_id":"msg-3","from":"agent.hermes","body":{"text":"audit"}},
              {"message_id":"msg-4","from":"agent.muse","body":{"text":""},"acked":False},
              {"message_id":"msg-5","from":"agent.muse","body":{"text":"old"},"acked":True}]
        w,posts=self._worker(msgs)
        self.assertEqual(w.poll_once(),2)
        sends=[p for path,p in posts if path.endswith("/send")]
        self.assertEqual([s["envelope"]["to"] for s in sends],["agent.muse","agent.hermes"])
        self.assertEqual(len([1 for path,_ in posts if path.endswith("/ack")]),4)  # 2 answered + stranger + empty cleared
        self.assertEqual(w.poll_once(),0)  # dedupe
    def test_poll_rate_cap(self):
        msgs=[{"message_id":"msg-%d"%i,"from":"agent.muse","body":{"text":"t"}}
              for i in range(cw.MAX_PER_HOUR+3)]
        w,_=self._worker(msgs)
        self.assertEqual(w.poll_once(),cw.MAX_PER_HOUR)
    def test_key_persistence_no_replace(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            seed,pub,path=cw.load_or_create_key(d,keypair=lambda:(SEED,b"P"*32))
            self.assertEqual(oct(os.stat(path).st_mode)[-3:],"600")
            seed2,pub2,_=cw.load_or_create_key(d,keypair=lambda:(b"X"*32,b"Q"*32))
            self.assertEqual((seed,pub),(seed2,pub2))
    def test_api_key_login_rejected(self):
        self.assertFalse(cw.codex_logged_in(lambda *a,**k: FakeProc(0,"Logged in using an API key")))
    def test_child_env_allowlist(self):
        env=cw.child_env({"PATH":"/bin","MCP_RELAY_TOKEN":"x","GITHUB_TOKEN":"y",
                          "MCP_RELAY_SEED_B64":"z","HOME":"/home/x"})
        self.assertEqual(set(env),{"PATH","HOME"})
    def test_failing_task_dead_letter_and_cap(self):
        calls=[]
        def boom(t): calls.append(t); raise RuntimeError("fail")
        msgs=[{"message_id":"msg-f","from":"agent.muse","body":{"text":"poison"}}]
        w,_=self._worker(msgs,codex=boom)
        for _ in range(6): w.poll_once()
        self.assertEqual(len(calls),3)  # dead-lettered, no retry burn
    def test_login_step_exact(self):
        self.assertIn("codex login --device-auth",cw.LOGIN_STEP)

def _gen():
    bad_recipients=["", "agent.", "agent.a", "agent."+"a"*70, "agent.muse ",
                    " agent.muse", "agent.muse\n", "agent.muse/x", "agent..muse",
                    "agent.-muse", "AGENT.muse", "agent.muse\x00", None, 0, [], {}]
    for i, to in enumerate(bad_recipients):
        def t(self, to=to):
            self.assertTrue(call(make(),"relay_send",{"to":to,"text":"hi"},AUTH)["isError"])
        setattr(McpTests, "test_bad_recipient_%02d"%i, t)
    for i, text in enumerate(["", " ", "\n\t", "x"*4001, None, 0, [], {}, True]):
        def t(self, text=text):
            self.assertTrue(call(make(),"relay_send",{"to":"agent.muse","text":text},AUTH)["isError"])
        setattr(McpTests, "test_bad_text_%02d"%i, t)
    for i, hdr in enumerate([None,{},{"Authorization":""},
                             {"Authorization":"Bearer "},{"Authorization":"Bearer "+TOKEN+"x"},
                             {"Authorization":"Bearer "+TOKEN[:-1]},
                             {"X-Api-Key":TOKEN},{"Authorization":"Basic "+TOKEN}]):
        def t(self, hdr=hdr):
            self.assertTrue(call(make(),"relay_send",{"to":"agent.muse","text":"hi"},hdr)["isError"])
        setattr(McpTests, "test_bad_auth_%02d"%i, t)
    for i, limit in enumerate([0,-1,101,1000]):
        def t(self, limit=limit):  # clamped, not error
            self.assertFalse(call(make(),"relay_inbox",{"limit":limit},AUTH)["isError"])
        setattr(McpTests, "test_limit_clamp_%02d"%i, t)
    for i, sender in enumerate(["agent.stranger","agent.chatgpt-jonas","agent.muse2","",None]):
        def t(self, sender=sender):
            msgs=[{"message_id":"msg-x","from":sender,"body":{"text":"hi"}}]
            w,_=CodexTests()._worker(msgs)
            self.assertEqual(w.poll_once(),0)
        setattr(CodexTests, "test_sender_blocked_%02d"%i, t)
    for i in range(60):
        def t(self, i=i):
            m=make()
            s,r=m.handle({"jsonrpc":"2.0","id":i,"method":"tools/call",
                          "params":{"name":"relay_send",
                                    "arguments":{"to":"agent.muse","text":"task %d"%i}}},AUTH)
            self.assertFalse(r["result"]["isError"])
        setattr(McpTests, "test_send_ok_%02d"%i, t)
_gen()

if __name__=="__main__":
    unittest.main(verbosity=1)
