"""Run: python3 docs/how-to/collect-snapshots/test_add_environment.py"""
from add_environment import reachable

PROD, PROD2, DEV, UNLISTED = "1" * 12, "3" * 12, "2" * 12, "4" * 12
ACCOUNTS = {PROD: "production", PROD2: "production", DEV: "non-production"}


def arn(account, name):
    return f"arn:aws:iam::{account}:{name}"


def allow(principal, **extra):
    return {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **extra}


def check(name, want, statements, others=None):
    target = arn(PROD, "role/target")
    collected = {PROD: {target: {"Statement": statements}}}
    for role, more in (others or {}).items():
        collected.setdefault(role.split(":")[4], {})[role] = {"Statement": more}
    got = reachable(target, ACCOUNTS, collected)
    assert got is want, f"{name}: {got}, want {want}"


dev, dev_root = {"AWS": arn(DEV, "role/ci")}, {"AWS": arn(DEV, "root")}
bridge, prod2_root = arn(PROD2, "role/bridge"), {"AWS": arn(PROD2, "root")}
service, condition = {"Service": "ec2.amazonaws.com"}, {"StringEquals": {"sts:ExternalId": "x"}}

check("dev role", True, [allow(dev)])
check("dev account", True, allow(dev_root))
check("dev account by its number", True, [allow({"AWS": DEV})])
check("everyone", True, [allow("*")])
check("everyone, as AWS", True, [allow({"AWS": "*"})])
check("dev beside an unlisted account", True, [allow({"AWS": [arn(UNLISTED, "root"), arn(DEV, "root")]})])
check("dev through a role", True, [allow({"AWS": bridge})], {bridge: [allow(dev)]})
check("dev through a whole account", True, [allow(prod2_root)], {bridge: [allow(dev)]})
check("only a service", False, [allow(service)])
check("only production", False, [allow({"AWS": bridge})], {bridge: [allow(service)]})
check("a loop in production", False, [allow({"AWS": bridge})], {bridge: [allow({"AWS": arn(PROD, "role/target")})]})
check("a production user", False, [allow({"AWS": arn(PROD2, "user/ann")})])
check("only sts:TagSession", False, [allow(dev, Action="sts:TagSession")])
check("unlisted account", None, [allow({"AWS": arn(UNLISTED, "root")})])
check("role not collected", None, [allow({"AWS": bridge})])
check("account not collected", None, [allow(prod2_root)])
check("dev with a condition", None, [allow(dev, Condition=condition)])
check("everyone with a condition", None, [allow("*", Condition=condition)])
check("a condition on the way", None, [allow({"AWS": bridge})], {bridge: [allow(dev, Condition=condition)]})
check("an unlisted account on the way", None, [allow({"AWS": bridge})], {bridge: [allow({"AWS": arn(UNLISTED, "root")})]})
check("deny", None, [allow(dev), {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}])
check("identity provider", None, [allow({"Federated": "accounts.google.com"}, Action="sts:AssumeRoleWithWebIdentity")])
check("deleted principal", None, [allow({"AWS": "AROAEXAMPLEID"})])
check("NotPrincipal", None, [{"Effect": "Allow", "NotPrincipal": dev, "Action": "sts:AssumeRole"}])
print("ok")
