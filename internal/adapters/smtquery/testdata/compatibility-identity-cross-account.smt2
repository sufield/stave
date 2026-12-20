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
(declare-const |p:arn:aws:iam::111111111111:user/alice| Principal)
(declare-const |a:s3:GetObject| Action)
(declare-const |r:arn:aws:s3:::ledger/*| Resource)
(declare-const |r:arn:aws:s3:::partner/*| Resource)
(declare-const |r:arn:aws:s3:::vault/*| Resource)
(assert (distinct |r:arn:aws:s3:::ledger/*| |r:arn:aws:s3:::partner/*| |r:arn:aws:s3:::vault/*|))
(declare-const eval_principal Principal)
(declare-const eval_action Action)
(declare-const eval_resource Resource)
; s0 = identity:arn:aws:iam::111111111111:user/alice|Read|0 (Allow)
(define-fun s0 ((p Principal) (a Action) (r Resource) (u Bool)) Bool (and (= p |p:arn:aws:iam::111111111111:user/alice|) (= a |a:s3:GetObject|) (or (= r |r:arn:aws:s3:::vault/*|) (= r |r:arn:aws:s3:::ledger/*|) (= r |r:arn:aws:s3:::partner/*|)) true (or (= r |r:arn:aws:s3:::ledger/*|) (and u (= r |r:arn:aws:s3:::vault/*|)))))
(define-fun access ((p Principal) (a Action) (r Resource) (u Bool)) Bool (and (s0 p a r u) (not false)))
(push 1)
(assert (access |p:arn:aws:iam::111111111111:user/alice| |a:s3:GetObject| |r:arn:aws:s3:::partner/*| false))
(echo "compatibility: arn:aws:iam::111111111111:user/alice s3:GetObject arn:aws:s3:::partner/* | sat = permitted, unsat = not permitted")
(check-sat)
(pop 1)
