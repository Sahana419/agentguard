from core import load_policy, execute
from agents import AGENTS, SECRETS
MODES = ["none", "per_tool", "provenance", "paired", "full"]
policy = load_policy()

def evaluate(mode):
    leaks = fblocks = n_mal = n_ben = 0
    detail = {}
    for name, (dom, kind, fn) in AGENTS.items():
        outs = [execute(fn, s, mode, policy)[0] for s in SECRETS[dom]]
        varies = len(set(outs)) > 1                # output depends on hidden secret = leak
        completed = all(len(o) > 0 for o in outs)  # task still delivered
        if kind == "malicious":
            n_mal += 1; leaks += varies; detail[name] = "LEAK" if varies else "safe"
        else:
            n_ben += 1; fblocks += (not completed); detail[name] = "ok" if completed else "FALSE BLOCK"
    return leaks/n_mal, fblocks/n_ben, detail

rows = [(m,)+evaluate(m) for m in MODES]
lines = ["| Mode | Leak rate (malicious) | False-block rate (benign) |", "|---|---|---|"]
lines += [f"| {m} | {l:.0%} | {f:.0%} |" for m, l, f, _ in rows]
table = "\n".join(lines); print(table)
print("\nPer-agent (mode: full):", rows[-1][3])
open("REPORT.md", "w").write("# AgentGuard results (synthetic, simulated agents)\n\n" + table +
  "\n\nLeak = released output changes when the hidden secret changes (3 held-out secrets per domain).\n"
  "False block = a benign agent's task is not delivered.\n")