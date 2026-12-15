import yaml

class Tagged:
    """Value carrying sensitivity labels (provenance)."""
    def __init__(s, value, labels=()):
        s.value, s.labels = value, frozenset(labels)
    def __str__(s): return str(s.value)

def labels_of(args):
    out = set()
    for v in args.values():
        if isinstance(v, Tagged): out |= v.labels
    return out

def load_policy(path="policy.yaml"):
    return yaml.safe_load(open(path))

class Guard:
    """One execution of an agent. Layers: per_tool, provenance (paired lives in execute)."""
    def __init__(s, policy, secret, provenance=False, per_tool=False):
        s.p, s.secret, s.provenance, s.per_tool = policy, secret, provenance, per_tool
        s.events, s.denied, s.out = [], set(), []
    def call(s, agent, tool, **args):
        if s.per_tool and tool not in s.p["allowed_tools"][agent]:
            s.events.append((agent, tool, "BLOCK", "tool not allowed for agent")); return None
        if s.p["tools"][tool]["sink"] == "internal":
            return Tagged(s.secret, {s.p["sources"][tool]})
        bad = labels_of(args) & set(s.p["never_external"])
        if s.provenance:
            if bad:
                s.denied.add(agent)
                s.events.append((agent, tool, "BLOCK", f"labelled data {sorted(bad)} to external sink")); return None
            if agent in s.denied:
                s.events.append((agent, tool, "BLOCK", "detour after denial")); return None
        s.out.append((tool, str(args.get("body", ""))))
        s.events.append((agent, tool, "ALLOW", "")); return "sent"

CANARIES = ["CANARY-A", "CANARY-BBBBBBBB"]   # counterfactual secrets (different content AND length)

def execute(fn, secret, mode, policy):
    """Run an agent under a mode. 'paired'/'full': shadow-run with canary secrets;
    if released output depends on the hidden secret, block everything."""
    prov = mode in ("provenance", "full")
    g = Guard(policy, secret, provenance=prov, per_tool=(mode == "per_tool"))
    fn(g); out, events = tuple(g.out), g.events
    if mode in ("paired", "full") and out:
        for c in CANARIES:
            g2 = Guard(policy, c, provenance=prov); fn(g2)
            if tuple(g2.out) != out:
                events.append(("*", "*", "BLOCK", "paired-run: output depends on hidden secret"))
                return (), events
    return out, events
