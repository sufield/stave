# Control DSL Migration Guide

This guide describes how to migrate control files across DSL schema versions.

Current control spec version: `1.1.0` (`dsl_version: ctrl.v1.1.0`).

## Version Policy

`dsl_version` names a semantic version of the control spec: `ctrl.v1`
or `ctrl.v1.MINOR.PATCH`. `ctrl.v1` is the only shorthand; it means
`1.0.0` and stays valid. A control that passes today keeps passing after
an upgrade: a stricter rule is an error only for controls that declare
the version that introduced it.

| Change to the spec | Bump |
|---|---|
| Clearer message, hint or documentation; same accept/reject result | Patch |
| New optional field, new operator, or new rule | Minor |
| Removed or renamed field, new required field, or changed evaluation meaning | Major |

| Control declares | Stave supporting `1.1.0` does |
|---|---|
| `ctrl.v1` or `ctrl.v1.0.x` | Accepts. Rules from `1.1.0` are warnings |
| `ctrl.v1.1.x` | Accepts. Rules from `1.1.0` are errors |
| `ctrl.v1.2.0` | Rejects. The fix says to upgrade Stave: it cannot know what the newer spec requires |
| `ctrl.v2`, `ctrl.v99.0` | Rejects as an unsupported version |
| `ctrl.v1.1`, `ctrl.v01.1.0`, `ctrl.v1.1.0-rc.1`, `1.1.0` | Rejects as malformed |

A newer minor is rejected, never accepted with a warning: a rule or field
this Stave does not know could make the control miss a violation silently.

The built-in catalog is checked with every rule as an error, whatever
version its controls declare.

## Changes in 1.1.0

`stave lint` gains six rules. They are errors for `ctrl.v1.1.x` and
warnings for `ctrl.v1` and `ctrl.v1.0.x`:

- `CONTROL_TEST_NOT_APPLICABLE`: an embedded test's asset is outside the control's scope.
- `CONTROL_TEST_VERDICT_MISMATCH`: an embedded test gets another verdict than it declares.
- `CONTROL_TYPE_MISMATCH`: a literal's type differs from the field's declared type.
- `CONTROL_CONTRADICTION`: one `all` group can never be true.
- `CONTROL_TAUTOLOGY`: one `any` group is always true.
- `CONTROL_VALUE_AND_PARAM`: a rule sets both `value` and `value_from_param`.

`CONTROL_ORDER_ON_STRING`, `CONTROL_UNDECLARED_FIELD`,
`CONTROL_UNKNOWN_ASSET_TYPE` and `CONTROL_SHADOWS_BUILTIN` are warnings
at every version. `CONTROL_KIND_TYPE_MISMATCH` is an error at every version:
the control asks for a kind that its asset type never has.

**Stave releases older than this one reject `ctrl.v1.1.0`.** Keep
`ctrl.v1` for controls that older Stave must also load.

## Migration Checklist

When you raise a control's `dsl_version`, use this checklist:

1. Update `dsl_version` in each control.
2. Validate with `stave lint --controls <dir>`.
3. Run evaluation against known test fixtures.
4. Compare findings for intentional changes only.
5. Update any internal docs or examples pinned to old syntax.

## Validation Command

```bash
stave lint --controls ./controls
```

Fix all validation issues before release.
