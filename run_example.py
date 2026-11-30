"""
Example driver. Copy this per finding. It wires accounts -> guarded sessions
-> a check -> evidence -> report. Cookies/headers below are placeholders; paste
your OWN test-account session values (grab them from Burp / Firefox devtools).
"""
import os
from harness import load_scope, GuardedSession
from checks import idor

HERE = os.path.dirname(__file__)
EV = os.path.join(HERE, "evidence")

guard = load_scope(os.path.join(HERE, "scope.yaml"))

# Account A = attacker (should NOT see B's data); Account B = victim (owns object).
attacker = GuardedSession(guard, EV, label="A(attacker)")
attacker.s.cookies.update({"session": "PASTE_ACCOUNT_A_SESSION"})

victim = GuardedSession(guard, EV, label="B(victim)")
victim.s.cookies.update({"session": "PASTE_ACCOUNT_B_SESSION"})

anon = GuardedSession(guard, EV, label="anon")

target = {
    "url_template": "https://api.ibotta.com/v1/orders/{id}",
    "victim_object_id": "PASTE_AN_OBJECT_ID_OWNED_BY_B",
    "ownership_marker": "victimB@example.com",
}

confirmed = idor.run(guard, EV, target, attacker, victim, anon)
print("IDOR confirmed:" , confirmed)
print("Now run: python report.py")
