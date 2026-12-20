; Stave SMT-LIB query: compatibility
; Pipe into any SMT-LIB v2 solver, e.g. stave-reason export smt ... | z3 -in
; Each (check-sat) is preceded by an (echo) label that says what sat and unsat mean.
; model coverage
;   modeled: resource_policy, kms_key_policy, trust_policy, identity_policy(same_account_allow,cross_account_needs_resource_policy)
;   not modeled: scp, permissions_boundary, session_policy, vpc_endpoint_policy
(set-option :produce-models true)
(declare-sort Principal 0)
(declare-sort Action 0)
(declare-sort Resource 0)
(declare-const |p:arn:aws:iam::111111111111:role/hop| Principal)
(declare-const |p:arn:aws:iam::111111111111:role/reader| Principal)
(declare-const |p:arn:aws:iam::111111111111:user/alice| Principal)
(assert (distinct |p:arn:aws:iam::111111111111:role/hop| |p:arn:aws:iam::111111111111:role/reader| |p:arn:aws:iam::111111111111:user/alice|))
(declare-const |a:sts:AssumeRole| Action)
(declare-const |r:arn:aws:iam::111111111111:role/reader| Resource)
(declare-const eval_principal Principal)
(declare-const eval_action Action)
(declare-const eval_resource Resource)
; s0 = identity:arn:aws:iam::111111111111:user/alice|AssumeReader|0 (Allow)
(define-fun s0 ((p Principal) (a Action) (r Resource) (u Bool)) Bool (and (= p |p:arn:aws:iam::111111111111:user/alice|) (= a |a:sts:AssumeRole|) (= r |r:arn:aws:iam::111111111111:role/reader|) true (and (= r |r:arn:aws:iam::111111111111:role/reader|) (not (and (= a |a:sts:AssumeRole|) (= r |r:arn:aws:iam::111111111111:role/reader|))))))
; s1 = trust:arn:aws:iam::111111111111:role/reader|Trust|0 (Allow)
(define-fun s1 ((p Principal) (a Action) (r Resource) (u Bool)) Bool (and (= p |p:arn:aws:iam::111111111111:role/hop|) (= a |a:sts:AssumeRole|) (= r |r:arn:aws:iam::111111111111:role/reader|) true))
(define-fun access ((p Principal) (a Action) (r Resource) (u Bool)) Bool (and (or (s0 p a r u) (s1 p a r u)) (not false)))
(push 1)
(assert (access |p:arn:aws:iam::111111111111:user/alice| |a:sts:AssumeRole| |r:arn:aws:iam::111111111111:role/reader| false))
(echo "compatibility: arn:aws:iam::111111111111:user/alice sts:AssumeRole arn:aws:iam::111111111111:role/reader | sat = permitted, unsat = not permitted")
(check-sat)
(pop 1)
