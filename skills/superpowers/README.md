# Stave Skills for Superpowers

Skills for [Superpowers](https://github.com/obra/superpowers), a skill-based agent
framework. They take an agent from a cloud-security task to the Stave commands that
answer it.

| Skill | What it does |
|---|---|
| `verifying-cloud-security` | The one to start with: collect, lint, evaluate, and prove that a fix worked. Each phase ends with an exit code to check. |
| `writing-stave-controls` | Write a new control, tests first. |
| `writing-steampipe-mappings` | Turn the rows of a Steampipe table into a snapshot that Stave reads. |

Everything they use is in the public [stave](https://github.com/sufield/stave)
repository, or named with its link. Run the commands from the root of a clone: some of
them use files in `examples/` and `internal/`.

## Install

The skills are not part of [obra/superpowers](https://github.com/obra/superpowers).
Copy them into the skills folder of your install:

```bash
SUPERPOWERS=~/.superpowers  # change it to your install
mkdir -p "$SUPERPOWERS/skills/stave"
cp -r skills/superpowers/* "$SUPERPOWERS/skills/stave/"
```

## Format

```
<skill-name>/
├── SKILL.md              frontmatter, workflow, checkpoints
├── <reference-file>.md   detail, read when it is needed
└── <template>.yaml       a file to fill in
```

## More

- Every command and flag: `docs/command-reference.md`, or `stave <command> --help`
- What the results mean: `docs/evaluation-semantics.md`
- The fields of each asset type: `internal/schemas/observation/v1/asset-types/`
