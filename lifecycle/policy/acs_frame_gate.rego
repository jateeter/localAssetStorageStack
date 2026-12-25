# Deterministic ACS frame-establishment policy (localAssetStorageStack#40,
# RealityEngine_CI#928, OWASP ACS v0.1.5 / A2 / A15).
#
# Pure deterministic Rego v1 only: no http.send, no time.now_ns, no external
# I/O. The SHA-256 of this module is pinned in every frame's policyReferences
# and frame-built receipt, and serves as the rung-4 OPA interoperability oracle
# alongside lifecycle/src/frame-policy.js.
#
# Fail-closed semantics:
# - Missing/null vote -> deny (missing_entry_vote)
# - Missing/empty disposition -> deny (missing_vote_disposition)
# - Unknown disposition (not in allow|ask|deny) -> deny (unknown_vote_disposition)
# - Quorum always enforced (default 5-of-5; requiredQuorum < 5 or voterCount < required) -> deny (insufficient_quorum)
# - Cryptographic signature verification required (signaturesVerified == true,
#   quorumAgreed == true, verified == true) -> deny (split_or_unverifiable_vote)
package re.acs.frame_gate

import rego.v1

bundle_version := "re-acs-frame-gate/1.0.0"

default_required_quorum := 5

allowed_dispositions := {"allow", "ask", "deny"}

default allow := false

default disposition := "deny"

deny_reasons contains "missing_entry_vote" if {
	not input.vote
}

deny_reasons contains "missing_vote_disposition" if {
	input.vote != null
	not input.vote.disposition
}

deny_reasons contains "missing_vote_disposition" if {
	input.vote != null
	input.vote.disposition == ""
}

deny_reasons contains "unknown_vote_disposition" if {
	input.vote != null
	input.vote.disposition != ""
	not input.vote.disposition in allowed_dispositions
}

deny_reasons contains "split_or_unverifiable_vote" if {
	input.vote != null
	not input.vote.signaturesVerified
}

deny_reasons contains "split_or_unverifiable_vote" if {
	input.vote != null
	not input.vote.quorumAgreed
}

deny_reasons contains "split_or_unverifiable_vote" if {
	input.vote != null
	not input.vote.verified
}

deny_reasons contains "insufficient_quorum" if {
	input.vote != null
	not input.vote.voterCount
}

deny_reasons contains "insufficient_quorum" if {
	input.vote != null
	input.vote.voterCount < default_required_quorum
}

deny_reasons contains "insufficient_quorum" if {
	input.vote != null
	input.vote.requiredQuorum != null
	input.vote.requiredQuorum < default_required_quorum
}

deny_reasons contains "insufficient_quorum" if {
	input.vote != null
	input.vote.requiredQuorum != null
	input.vote.voterCount < input.vote.requiredQuorum
}

deny_reasons contains "policy_bundle_version_mismatch" if {
	input.vote != null
	input.vote.policyBundleVersion != ""
	input.vote.policyBundleVersion != bundle_version
}

deny_reasons contains "policy_digest_mismatch" if {
	input.vote != null
	input.vote.policyDigest != ""
	input.pinnedDigest != ""
	input.vote.policyDigest != input.pinnedDigest
}

deny_reasons contains reason if {
	input.vote != null
	input.vote.disposition == "deny"
	some reason in input.vote.reasonCodes
}

deny_reasons contains "vote_denied" if {
	input.vote != null
	input.vote.disposition == "deny"
	count(input.vote.reasonCodes) == 0
}

deny_reasons contains "ask_requires_human_step" if {
	input.vote != null
	input.vote.disposition == "ask"
	not input.vote.escalationApproved
	input.firstRole in {"engine", "starter", ""}
}

allow if {
	count(deny_reasons) == 0
}

disposition := "ask" if {
	allow
	input.vote != null
	input.vote.disposition == "ask"
} else := "allow" if {
	allow
} else := "deny"

decision := {
	"allow": allow,
	"disposition": disposition,
	"reasonCodes": sort([r | some r in deny_reasons]),
	"bundleVersion": bundle_version,
}
