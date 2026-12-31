# reason

This app checks Stave's IAM escalation findings a second way. It reads a saved snapshot of IAM, asks three reasoning engines which users and roles can become more powerful, and accepts only an answer that all three give:

- **Z3** and **cvc5** decide one question at a time: is there a target on which this user is allowed every action that this control needs?
- **Soufflé** works out every answer at once, and the paths from one user or role to the next, up to an admin.

It shares no code with Stave or with `transform`, so a bug there does not repeat here.

## Run it

You need Go with a C compiler, and exactly these versions of the engines on your `PATH`; with any other, the app stops:

| Engine | Version | Install |
|---|---|---|
| Z3 | 5.5.0 | `pip install z3-solver==5.5.0.0`, or `brew install z3` |
| cvc5 | 1.5.0 | [The release page](https://github.com/cvc5/cvc5/releases/tag/cvc5-1.5.0): a static build for your system |
| Soufflé | 2.5 | [The release page](https://github.com/souffle-lang/souffle/releases/tag/2.5), or `brew install souffle` |

```bash
go build .
./reason run ../privesc/demo/testdata/labs/privesc4.db
./reason compare <a run file of the iam app>   # needs Stave's findings in it
make gate                                      # every test, under a minute on a laptop
```

`run` prints one line of JSON for each user or role and control:

| Verdict | Meaning |
|---|---|
| `SAT` | Can use it. `witness` is on whom or what, and `grants` the statements that allow it. `latent` means only on something that does not exist yet |
| `SAT_IF` | Can use it if everything in `depends_on` holds |
| `UNSAT` | Cannot use it |
| `ALREADY_ADMIN` | Is allowed everything, so has nothing to gain |
| `INCONCLUSIVE` | Allowed only on `resource`, and the snapshot does not say if that exists |
| `UNDECIDED` | A solver gave up |

`path_to_admin` is the shortest way to an admin who is in the snapshot now.

Exit codes: 0 done; 1 `compare` found a disagreement with Stave; 2 bad input, or an engine that is missing or has the wrong version; 3 the encoding is not the frozen one; 4 the engines disagree.

## What it does not check

- 29 of the 65 escalation controls are encoded. `compare` lists findings of the others as `NOT_ENCODED`.
- Service control policies, resource control policies, session policies, and the policies of resources other than roles.
- Conditions, except on `aws:TokenIssueTime`. If the answer depends on any other one, the verdict is `SAT_IF`.
- Whether the target has more access. It asks only if a user or role can reach a target, so `compare` can disagree with the [`iam`](../iam) app, which reports only what gives more access.
- What all three engines are told: who is an admin already, whom a role trusts, and whether another version of a policy gives more. Go works these out once, so only the tests check them.

`encoding/FROZEN` holds the hash of the reviewed encoding. After a reviewed change, `go run . freeze` writes a new one.
