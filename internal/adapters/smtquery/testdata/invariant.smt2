; Stave SMT-LIB query: invariant
; Pipe into any SMT-LIB v2 solver, e.g. stave-reason export smt ... | z3 -in
; Each (check-sat) is preceded by an (echo) label that says what sat and unsat mean.
; model coverage
;   modeled: predicate_tree, eq_ne_in_present_absent_operators
;   not modeled: condition_value_context, open_universe_string_constraints
(set-option :produce-models true)
(declare-sort PropString 0)
(declare-const |prop:properties.storage.access.public_read| Bool)
(declare-const |prop:properties.storage.kind| PropString)
(declare-const |str:bucket| PropString)
(push 1)
(assert (and (= |prop:properties.storage.access.public_read| true) (not (= |prop:properties.storage.kind| |str:bucket|))))
(echo "invariant: CTL.TEST.PUBLIC.001 | sat = an input triggers the unsafe condition (invariant does not hold), unsat = invariant holds")
(check-sat)
(pop 1)
