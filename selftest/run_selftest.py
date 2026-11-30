import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from harness import load_scope, GuardedSession
from checks import idor, reflected_xss

HERE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(HERE, "evidence")
guard = load_scope(os.path.join(HERE, "scope.yaml"))
BASEURL = "http://127.0.0.1:8899"

attacker = GuardedSession(guard, EV, label="A(attacker)")
victim   = GuardedSession(guard, EV, label="B(victim)")
anon     = GuardedSession(guard, EV, label="anon")

idor_ok = idor.run(guard, EV, {
    "url_template": BASEURL + "/v1/orders/{id}",
    "victim_object_id": "1002",
    "ownership_marker": "victimB@example.com",
}, attacker, victim, anon)

xss_ok = reflected_xss.run(guard, EV, {
    "url_template": BASEURL + "/search?q={payload}",
}, attacker)

print("IDOR confirmed :", idor_ok)
print("XSS  confirmed :", xss_ok)
