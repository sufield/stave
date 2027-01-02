package engine

// EvalVersion identifies the evaluation semantics the engine
// fingerprints under. Increment when evaluation behaviour changes
// (e.g. new operators, changed missing-field handling, coercion
// rules) — even if predicate syntax stays the same.
//
// The constant lives with the engine (not with the CEL adapter)
// because the engine emits it in FingerprintPolicy. Adapters
// implement controldef.PredicateEval with semantics that match
// this version; if a future adapter implements different semantics
// it would need its own version constant in its own fingerprint
// contribution.
//
// The value retains the historical "stave-cel/" prefix so
// existing fingerprint goldens stay stable — the migration is
// import-path-only.
const EvalVersion = "stave-cel/1.22" // 1.22: a subnet is uncovered only when no unread rule or prefix list could cover it; 1.21: a CIDR coverage check is undecided, and names what it couldn't read, when a subnet or rule is missing or malformed; 1.20: a kind that the list of asset types doesn't allow counts as not collected; 1.19: a chain with scope account also fires for one resource without account_id; 1.18: chain_rules saves the rules of the chains; 1.17: unchecked_chains also lists chains whose resources lack the scope_field; 1.16: unchecked_chains lists chains with scope account that resources without account_id kept from being ruled out; 1.15: an asset is seen when its own collector's newest snapshot has it; 1.14: findings and chains say when an asset that is missing from the newest snapshot was last seen; 1.13: a marker whose field is missing is undecided, not a recorded fact; 1.12: unchecked_chains lists chains that missing data kept from being ruled out; 1.11: near misses say whether the missing control holds, and chains match findings by asset; 1.10: identity.reconnaissance only from collected policies; 1.9: an any block over all branches is confirmed only by a whole branch; 1.5: a pass on absent or null data is INDETERMINATE; 1.6: INCONCLUSIVE status; 1.7: inconclusive checks are reported; 1.8: an absent any_in_field list is unknown
