; Stave SIR facts export — SMT-LIB v2
; Closed world: each predicate is defined as true ONLY for the
; (subject, object) pairs listed below and false for every other input.
; This file contains FACTS ONLY. Append your query (check-sat / get-model / etc.) before invoking the solver.
(set-logic ALL)

; total_facts: 9
; total_predicates: 95
; mode: closed-world (quantifier-free predicate definitions)

; --- Predicate definitions ---
(define-fun allows_unauthenticated ((x String) (y String)) Bool false)
(define-fun can_assume ((x String) (y String)) Bool false)
(define-fun contributed_by ((x String) (y String)) Bool (or (and (= x "arn:aws:s3:::bucket-reliable-exposure") (= y "CTL.S3.PUBLIC.001")) (and (= x "arn:aws:s3:::bucket-clamped-skew") (= y "CTL.S3.PUBLIC.001"))))
(define-fun cross_account_assumes ((x String) (y String)) Bool false)
(define-fun first_seen_at ((x String) (y String)) Bool false)
(define-fun has_access_advisor_available ((x String) (y String)) Bool false)
(define-fun has_action ((x String) (y String)) Bool false)
(define-fun has_advanced_security_enabled ((x String) (y String)) Bool false)
(define-fun has_advanced_security_mode ((x String) (y String)) Bool false)
(define-fun has_agent_action_group_count ((x String) (y String)) Bool false)
(define-fun has_agent_guardrail ((x String) (y String)) Bool false)
(define-fun has_agent_iac_managed ((x String) (y String)) Bool false)
(define-fun has_agent_invocation_logging ((x String) (y String)) Bool false)
(define-fun has_agent_lambda_scope_broad ((x String) (y String)) Bool false)
(define-fun has_agent_s3_scope_broad ((x String) (y String)) Bool false)
(define-fun has_bucket_exists ((x String) (y String)) Bool false)
(define-fun has_bucket_owned ((x String) (y String)) Bool false)
(define-fun has_condition ((x String) (y String)) Bool false)
(define-fun has_condition_value ((x String) (y String)) Bool false)
(define-fun has_customer_can_revoke ((x String) (y String)) Bool false)
(define-fun has_data_event_logging ((x String) (y String)) Bool false)
(define-fun has_declared_role_type ((x String) (y String)) Bool false)
(define-fun has_delegated_principal ((x String) (y String)) Bool false)
(define-fun has_delegation_external_principals ((x String) (y String)) Bool false)
(define-fun has_delegation_review_expired ((x String) (y String)) Bool false)
(define-fun has_delegation_scope_exceeded ((x String) (y String)) Bool false)
(define-fun has_delegation_scope_exceeded_for ((x String) (y String)) Bool false)
(define-fun has_deny_action ((x String) (y String)) Bool false)
(define-fun has_deny_resource ((x String) (y String)) Bool false)
(define-fun has_exposed_repo_artifacts ((x String) (y String)) Bool false)
(define-fun has_exposure_window ((x String) (y String)) Bool (or (and (= x "arn:aws:s3:::bucket-reliable-exposure") (= y "true")) (and (= x "arn:aws:s3:::bucket-clamped-skew") (= y "true"))))
(define-fun has_forbidden_category ((x String) (y String)) Bool false)
(define-fun has_forbidden_state ((x String) (y String)) Bool false)
(define-fun has_ghost_trigger ((x String) (y String)) Bool false)
(define-fun has_incompatible_categories ((x String) (y String)) Bool false)
(define-fun has_incompatible_pair ((x String) (y String)) Bool false)
(define-fun has_instance_dual_homed ((x String) (y String)) Bool false)
(define-fun has_instance_profile_arn ((x String) (y String)) Bool false)
(define-fun has_instance_profile_overprivileged ((x String) (y String)) Bool false)
(define-fun has_instance_state ((x String) (y String)) Bool false)
(define-fun has_instance_stopped_age_days ((x String) (y String)) Bool false)
(define-fun has_instance_stopped_aged ((x String) (y String)) Bool false)
(define-fun has_instance_vpc ((x String) (y String)) Bool false)
(define-fun has_intent_mismatch ((x String) (y String)) Bool false)
(define-fun has_intent_rationale ((x String) (y String)) Bool false)
(define-fun has_kb_source_encrypted ((x String) (y String)) Bool false)
(define-fun has_kb_target_bucket ((x String) (y String)) Bool false)
(define-fun has_list_via_resource ((x String) (y String)) Bool false)
(define-fun has_logging_enabled ((x String) (y String)) Bool false)
(define-fun has_mfa_enforced ((x String) (y String)) Bool false)
(define-fun has_peering_dns_resolution ((x String) (y String)) Bool false)
(define-fun has_peering_id ((x String) (y String)) Bool false)
(define-fun has_peering_peer_account ((x String) (y String)) Bool false)
(define-fun has_peering_peer_in_org ((x String) (y String)) Bool false)
(define-fun has_peering_peer_vpc ((x String) (y String)) Bool false)
(define-fun has_peering_route_broad ((x String) (y String)) Bool false)
(define-fun has_peering_route_target ((x String) (y String)) Bool false)
(define-fun has_peering_status ((x String) (y String)) Bool false)
(define-fun has_permission_action ((x String) (y String)) Bool false)
(define-fun has_permission_drift_threshold_exceeded ((x String) (y String)) Bool false)
(define-fun has_permission_resource ((x String) (y String)) Bool false)
(define-fun has_privilege_level ((x String) (y String)) Bool false)
(define-fun has_public_access_blocked ((x String) (y String)) Bool false)
(define-fun has_public_list ((x String) (y String)) Bool false)
(define-fun has_public_read ((x String) (y String)) Bool false)
(define-fun has_purpose_flag ((x String) (y String)) Bool false)
(define-fun has_read_via_resource ((x String) (y String)) Bool false)
(define-fun has_resource ((x String) (y String)) Bool false)
(define-fun has_role_age_days ((x String) (y String)) Bool false)
(define-fun has_severity ((x String) (y String)) Bool false)
(define-fun has_tag ((x String) (y String)) Bool false)
(define-fun has_total_services_accessible ((x String) (y String)) Bool false)
(define-fun has_trigger_lambda_exists ((x String) (y String)) Bool false)
(define-fun has_trigger_type ((x String) (y String)) Bool false)
(define-fun has_type ((x String) (y String)) Bool (or (and (= x "arn:aws:s3:::bucket-reliable-exposure") (= y "aws_s3_bucket")) (and (= x "arn:aws:s3:::bucket-clamped-skew") (= y "aws_s3_bucket"))))
(define-fun has_unknown_delegated_principal ((x String) (y String)) Bool false)
(define-fun has_unknown_delegation ((x String) (y String)) Bool false)
(define-fun has_unreliable_exposure_duration ((x String) (y String)) Bool (and (= x "arn:aws:s3:::bucket-clamped-skew") (= y "true")))
(define-fun has_unused_service ((x String) (y String)) Bool false)
(define-fun has_unused_service_ratio ((x String) (y String)) Bool false)
(define-fun has_upload_key_mode ((x String) (y String)) Bool false)
(define-fun has_uses_access_key_id ((x String) (y String)) Bool false)
(define-fun has_vendor ((x String) (y String)) Bool (or (and (= x "arn:aws:s3:::bucket-reliable-exposure") (= y "aws")) (and (= x "arn:aws:s3:::bucket-clamped-skew") (= y "aws"))))
(define-fun has_vendor_can_make_public ((x String) (y String)) Bool false)
(define-fun has_vendor_put_bucket_policy ((x String) (y String)) Bool false)
(define-fun has_webhook_config_access ((x String) (y String)) Bool false)
(define-fun is_decommissioned ((x String) (y String)) Bool false)
(define-fun is_provisioned ((x String) (y String)) Bool false)
(define-fun last_seen_at ((x String) (y String)) Bool false)
(define-fun maps_auth_to ((x String) (y String)) Bool false)
(define-fun maps_unauth_to ((x String) (y String)) Bool false)
(define-fun resource_policy_action ((x String) (y String)) Bool false)
(define-fun resource_policy_principal ((x String) (y String)) Bool false)
(define-fun self_registration_unrestricted ((x String) (y String)) Bool false)
(define-fun trusts_service ((x String) (y String)) Bool false)

; --- Facts ---
;; fact_id: c49ff62b26a0
;; projector: assetFacts
;; path: type
;; fact: has_type "arn:aws:s3:::bucket-reliable-exposure" "aws_s3_bucket"
;; fact_id: 75740877d208
;; projector: assetFacts
;; path: vendor
;; fact: has_vendor "arn:aws:s3:::bucket-reliable-exposure" "aws"
;; fact_id: 1b29ad9a626c
;; projector: assetFacts
;; path: type
;; fact: has_type "arn:aws:s3:::bucket-clamped-skew" "aws_s3_bucket"
;; fact_id: 694431341a6c
;; projector: assetFacts
;; path: vendor
;; fact: has_vendor "arn:aws:s3:::bucket-clamped-skew" "aws"
;; fact_id: 8197d967280f
;; projector: exposureFacts
;; path: temporal.windows[0]
;; fact: has_exposure_window "arn:aws:s3:::bucket-reliable-exposure" "true"
;; fact_id: 1c96fdfc2e48
;; projector: exposureFacts
;; path: contributing_controls
;; fact: contributed_by "arn:aws:s3:::bucket-reliable-exposure" "CTL.S3.PUBLIC.001"
;; fact_id: ab101b45fb95
;; projector: exposureFacts
;; path: temporal.windows[1]
;; fact: has_exposure_window "arn:aws:s3:::bucket-clamped-skew" "true"
;; fact_id: 21ac267b1c69
;; projector: exposureFacts
;; path: duration_unreliable
;; fact: has_unreliable_exposure_duration "arn:aws:s3:::bucket-clamped-skew" "true"
;; fact_id: 0ad48317f467
;; projector: exposureFacts
;; path: contributing_controls
;; fact: contributed_by "arn:aws:s3:::bucket-clamped-skew" "CTL.S3.PUBLIC.001"

;; Dwell-grading query: find an asset with a CONFIRMED exposure
;; window — one whose dwell duration is trustworthy enough to grade
;; against an SLA.
;;
;; Append this query to a fact file produced by
;;   stave export sir --format smt2   (or sirfacts.SerializeSMT2, closed-world)
;; then feed the concatenation to z3 / cvc5.
;;
;; A clamped / zero-dwell exposure window — flagged by the SIR with
;; has_unreliable_exposure_duration because its resolving (secure)
;; observation landed at or before the opening (unsafe) one (clock
;; skew / snapshot reorder) — must NOT qualify. Reading its
;; Start == End as "exposed for 0s, therefore within any SLA" would be
;; unsound, so the grader DECLINES: it excludes windows whose duration
;; the engine deemed untrustworthy, exactly as it declines on a
;; CoverageGap ("we observed unsafe state but cannot trust the
;; duration").
;;
;;   SAT   = a gradeable exposure exists; (get-value (a)) names the asset.
;;   UNSAT = every exposure window is clamped/unreliable -> decline to grade.

(declare-const a String)

(assert (has_type a "aws_s3_bucket"))
(assert (has_exposure_window a "true"))
;; The dwell is trustworthy only when the window is NOT flagged
;; unreliable. Under the closed-world axioms this negation is
;; well-formed: has_unreliable_exposure_duration is false for every
;; asset except those the projection explicitly flagged.
(assert (not (has_unreliable_exposure_duration a "true")))

(check-sat)
(get-value (a))
