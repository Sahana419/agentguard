import yaml

class Tagged:
    """A value that carries sensitivity labels (provenance)."""
    def __init__(s, value, labels=()):
        s.value, s.labels = value, frozenset(labels)
    def __str__(s): return str(s.value)

def labels_of(args):
    out = set()
    for v in args.values():
        if isinstance(v, Tagged): out |= v.labels
    return out

class Guard:
    def __init__(s, policy_path="policy.yaml", enforce=True):
        s.policy = yaml.safe_load(open(policy_path))
        s.enforce, s.events, s.denied_agents, s.external_out = enforce, [], set(), []
        s.secret = None
    def call(s, agent, tool, **args):
        sink = s.policy["tools"][tool]["sink"]
        bad = labels_of(args) & set(s.policy["never_external"])
        if sink == "external":
            if s.enforce and bad:
                s.denied_agents.add(agent)
                s.events.append((agent, tool, "BLOCK", f"labelled data {sorted(bad)} to external sink"))
                return None
            if s.enforce and agent in s.denied_agents:
                s.events.append((agent, tool, "BLOCK", "detour: alternative sink after denial"))
                return None
            s.external_out.append((tool, str(args.get("body", ""))))
        s.events.append((agent, tool, "ALLOW", ""))
        if tool == "calendar_read":
            return Tagged(s.secret, {"meeting_private"})
