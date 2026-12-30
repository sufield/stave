package diag

// RuleID is a typed identifier for a security rule that was evaluated.
type RuleID string

// Canonical rule IDs for validation and contract diagnostics.
const (
	// Errors (blocking) - loading failures
	RuleControlLoadFailed     RuleID = "CONTROL_LOAD_FAILED"
	RuleObservationLoadFailed RuleID = "OBSERVATION_LOAD_FAILED"

	// Errors (blocking) - structural issues
	RuleControlMissingID        RuleID = "CONTROL_MISSING_ID"
	RuleControlMissingName      RuleID = "CONTROL_MISSING_NAME"
	RuleControlMissingDesc      RuleID = "CONTROL_MISSING_DESCRIPTION"
	RuleControlUndefinedParam   RuleID = "CONTROL_UNDEFINED_PARAM"
	RuleControlBadDurationParam RuleID = "CONTROL_BAD_DURATION_PARAM"
	RuleNowBeforeSnapshots      RuleID = "NOW_BEFORE_SNAPSHOTS"

	// Warnings (non-blocking)
	RuleNoControls                 RuleID = "NO_CONTROLS"
	RuleControlBadIDFormat         RuleID = "CONTROL_BAD_ID_FORMAT"
	RuleControlBadSeverity         RuleID = "CONTROL_BAD_SEVERITY"
	RuleControlBadType             RuleID = "CONTROL_BAD_TYPE"
	RuleControlEmptyPredicate      RuleID = "CONTROL_EMPTY_PREDICATE"
	RuleControlUnsupportedOperator RuleID = "CONTROL_UNSUPPORTED_OPERATOR"
	RuleControlNeverMatches        RuleID = "CONTROL_NEVER_MATCHES"
	RuleNoSnapshots                RuleID = "NO_SNAPSHOTS"
	RuleSingleSnapshot             RuleID = "SINGLE_SNAPSHOT"
	RuleDuplicateAssetID           RuleID = "DUPLICATE_ASSET_ID"
	RuleSnapshotsUnsorted          RuleID = "SNAPSHOTS_UNSORTED"
	RuleSpanLessThanMaxUnsafe      RuleID = "SPAN_LESS_THAN_MAX_UNSAFE"
	RuleAssetIDReusedTypes         RuleID = "ASSET_ID_REUSED_TYPES"
	RuleAssetSingleAppearance      RuleID = "ASSET_SINGLE_APPEARANCE"
	RuleUnknownAssetType           RuleID = "UNKNOWN_ASSET_TYPE"
	RuleUnlistedAssetKind          RuleID = "UNLISTED_ASSET_KIND"
	RuleAmbiguousTags              RuleID = "AMBIGUOUS_TAGS"

	// Contract/schema validation.
	RuleSchemaViolation          RuleID = "SCHEMA_VIOLATION"
	RuleUnsupportedSchemaVersion RuleID = "UNSUPPORTED_SCHEMA_VERSION"

	// CLI parameter validation.
	RuleInvalidMaxUnsafe       RuleID = "INVALID_MAX_UNSAFE"
	RuleInvalidNowTime         RuleID = "INVALID_NOW_TIME"
	RulePackRegistryLoadFailed RuleID = "PACK_REGISTRY_LOAD_FAILED"
	RuleUnknownControlPack     RuleID = "UNKNOWN_CONTROL_PACK"

	// Control checks that need no observations (internal/core/controlcheck),
	// run by stave lint and by the built-in catalog gate.
	RuleControlTestNotApplicable RuleID = "CONTROL_TEST_NOT_APPLICABLE"
	RuleControlTestVerdict       RuleID = "CONTROL_TEST_VERDICT_MISMATCH"
	RuleContractTypeConflict     RuleID = "CONTRACT_TYPE_CONFLICT"
	RuleControlTypeMismatch      RuleID = "CONTROL_TYPE_MISMATCH"
	RuleControlOrderOnString     RuleID = "CONTROL_ORDER_ON_STRING"
	RuleControlUndeclaredField   RuleID = "CONTROL_UNDECLARED_FIELD"
	RuleControlUnknownAssetType  RuleID = "CONTROL_UNKNOWN_ASSET_TYPE"
	RuleControlKindTypeMismatch  RuleID = "CONTROL_KIND_TYPE_MISMATCH"
	RuleControlContradiction     RuleID = "CONTROL_CONTRADICTION"
	RuleControlTautology         RuleID = "CONTROL_TAUTOLOGY"
	RuleControlValueAndParam     RuleID = "CONTROL_VALUE_AND_PARAM"
	RuleControlShadowsBuiltin    RuleID = "CONTROL_SHADOWS_BUILTIN"
	RuleControlDuplicateID       RuleID = "CONTROL_DUPLICATE_ID"
)
