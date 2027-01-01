"""Join accounts.csv with IAM role trust policies, for collect-snapshots.md.

Usage: add_environment.py ACCOUNTS_CSV IAM_DIR CAPTURED_AT > snapshot.json

IAM_DIR has one file for each collected account, <account_id>.json, as written by
`aws iam get-account-authorization-details`. The snapshot has the roles of the
production accounts. A role that can't be decided gets no field.
"""
import csv
import json
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path


def read_accounts(path):
    accounts = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            account, env = row["account_id"].strip(), row["environment"].strip()
            if not re.fullmatch(r"\d{12}", account):
                sys.exit(f"{path}: account_id {account!r} doesn't have 12 digits. A spreadsheet may have removed leading zeros.")
            if env not in ("production", "non-production"):
                sys.exit(f"{path}: environment of {account} is {env!r}. Write production or non-production, or remove the line if you don't know.")
            if accounts.setdefault(account, env) != env:
                sys.exit(f"{path}: {account} is listed with two environments.")
    return accounts


def read_roles(folder):
    """Return {account: {role ARN: trust policy}}. An account without a file wasn't collected."""
    collected = {}
    for path in sorted(Path(folder).glob("*.json")):
        data = json.loads(path.read_text())
        if data.get("IsTruncated") or data.get("NextToken"):
            sys.exit(f"{path}: pages are missing. Collect them all: a role that isn't in the file can't be followed.")
        collected[path.stem] = {r["Arn"]: r["AssumeRolePolicyDocument"] for r in data["RoleDetailList"]}
    return collected


def as_list(value):
    return value if isinstance(value, list) else [value]


def trusted(policy):
    """Return (principals that may assume the role, whether something can't be decided)."""
    principals, unclear = [], False
    for s in as_list(policy["Statement"]):
        actions = [a.lower() for a in as_list(s.get("Action", []))]
        if s["Effect"] == "Deny":
            return [], True  # it may take back any Allow
        if "NotAction" not in s and not any(fnmatchcase(a, "sts:assumerole*") or fnmatchcase("sts:assumerole", a) for a in actions):
            continue
        if s.get("Condition") or "NotAction" in s or "Principal" not in s:
            unclear = True
        elif s["Principal"] == "*":
            principals.append("*")
        else:
            for kind, names in s["Principal"].items():
                if kind == "AWS":
                    principals += as_list(names)
                elif kind != "Service":  # an AWS service is in no account; an identity provider is in no list
                    unclear = True
    return principals, unclear


def reachable(role, accounts, collected):
    """Return True, False, or None for undecided."""
    undecided, seen, todo = False, {role}, [role]
    while todo:
        current = todo.pop()
        policy = collected.get(current.split(":")[4], {}).get(current)
        if policy is None:  # not collected, or deleted
            undecided = True
            continue
        principals, unclear = trusted(policy)
        undecided |= unclear
        for p in principals:
            if p == "*":
                return True
            m = re.fullmatch(r"(?:arn:aws[\w-]*:iam::)?(\d{12})(?::(root|(role|user)/.+))?", p)
            env = accounts.get(m[1]) if m else None
            if env == "non-production":
                return True
            if env is None:
                undecided = True
            elif m[3] == "role":
                steps = [p]
            elif m[3] == "user":
                steps = []  # nobody assumes a user
            elif m[1] in collected:
                steps = list(collected[m[1]])  # the whole account: each of its roles is a step
            else:
                undecided, steps = True, []
            if env is not None:
                todo += [s for s in steps if s not in seen]
                seen.update(steps)
    return None if undecided else False


def snapshot(accounts, collected, captured_at):
    assets = []
    for account, roles in collected.items():
        if accounts.get(account) != "production":
            continue
        for arn in roles:
            role = {}
            answer = reachable(arn, accounts, collected)
            if answer is not None:
                role["cross_env"] = {"reachable_from_lower_env": answer}
            assets.append({"id": arn, "type": "aws_iam_role", "vendor": "aws",
                           "properties": {"identity": {"kind": "role", "role": role}}})
    return {"schema_version": "obs.v0.1", "captured_at": captured_at, "source": "deployed", "assets": assets}


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    json.dump(snapshot(read_accounts(sys.argv[1]), read_roles(sys.argv[2]), sys.argv[3]), sys.stdout, indent=2)
    print()
