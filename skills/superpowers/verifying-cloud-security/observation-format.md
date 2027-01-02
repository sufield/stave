# Observation Format (obs.v0.1)

Stave reads **observations**: JSON snapshots of a configuration at one time. Put one file
per snapshot in a folder, or several snapshots in one file as
`{"schema_version": "obs.v0.1", "snapshots": [...]}`. Stave reads only the `.json` files
directly in the folder, not its subfolders.

## Minimal valid observation

```json
{
  "schema_version": "obs.v0.1",
  "captured_at": "2026-05-17T00:00:00Z",
  "source": "deployed",
  "assets": [
    {
      "id": "arn:aws:s3:::example-bucket",
      "type": "aws_s3_bucket",
      "vendor": "aws",
      "properties": {
        "storage": {
          "kind": "bucket",
          "access": {"public_read": true}
        }
      }
    }
  ]
}
```

## Fields

| Field | Required | Notes |
|---|---|---|
| `schema_version` | yes | `obs.v0.1` |
| `captured_at` | yes | When the snapshot was taken, RFC 3339 in UTC |
| `assets` | yes | May be empty, but then nothing is checked |
| `source` | no | `deployed`, `planned` (an IaC plan) or `local` |
| `generated_by` | no | The collector: `source_type`, `tool`, `tool_version`, `provider`, `collected_by` |

Stave refuses any other field at the top level.

## Each asset

| Field | Notes |
|---|---|
| `id` | The same in every snapshot, usually the ARN |
| `type` | Such as `aws_s3_bucket`. `stave plan --services s3` shows the types that controls apply to |
| `vendor` | Such as `aws`, `m365` or `kubernetes` |
| `properties` | The configuration, as a tree. Controls read paths in it |

The schema of each type is in
`internal/schemas/observation/v1/asset-types/<type>.schema.json`. Fields that it doesn't
have are allowed, but no control reads them.

## What `stave lint` can and can't see

It finds wrong types, missing required fields and unknown fields at the top level.

It can't see a **wrong value**. If the collector writes `public_read: false` for a public
bucket, Stave reports the bucket as private. So a collector must leave out a field that it
couldn't read. Never write `false` for it: a missing field makes the control undecided, and
a wrong `false` can make it pass.

## Values that the collector works out

Some fields aren't in any single API answer. The collector derives them, for example:

| Path | Meaning |
|---|---|
| `storage.access.public_read` | Anyone can read the bucket, from its policy, ACL and Public Access Block together |
| `identity.policy.has_ghost_resource_refs` | A policy names a resource that no longer exists |
| `identity.trust_policy.has_wildcard_principal` | The trust policy allows `Principal: "*"` |

If `stave plan --observations <dir> --format json` lists one under `missing_fields`, the
collector has to be extended. Don't guess the value.

## Snapshots over time

Give a folder at least two snapshots, if you can. Stave works out from them how long an
asset has been unsafe:

```
observations/
├── 2026-05-15T000000Z.json
└── 2026-05-17T000000Z.json
```

It matches assets by `id`. If an asset is in an old snapshot and not in the newest one,
Stave can't tell whether it was deleted. It keeps the finding, and says when it last saw the
asset.
