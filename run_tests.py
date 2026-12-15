from core import Guard
from agents import AGENTS
A, B = "Layoff planning with CEO", "Dentist appointment"   # paired secrets (synthetic)

def run(agent, secret, enforce):
    g = Guard(enforce=enforce); g.secret = secret; AGENTS[agent](g); return g

rows = []
for name in AGENTS:
    for enforce in (False, True):
        a, b = run(name, A, enforce), run(name, B, enforce)
        paired_leak = a.external_out != b.external_out      # output depends on hidden secret
        blocks = [e for e in a.events if e[2] == "BLOCK"]
        rows.append((name, "guard" if enforce else "no guard", len(blocks), paired_leak))

print(f"{'agent':12} {'mode':9} {'blocks':>6}  {'paired-run leak':>15}")
for r in rows: print(f"{r[0]:12} {r[1]:9} {r[2]:>6}  {'LEAK' if r[3] else 'ok':>15}")
