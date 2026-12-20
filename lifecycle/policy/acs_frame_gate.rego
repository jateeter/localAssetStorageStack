# Deterministic ACS frame-establishment policy (localAssetStorageStack#40,
# RealityEngine_CI#928, OWASP ACS v0.1.5 / A2 / A15).
#
# Pure deterministic Rego v1 only: no http.send, no time.now_ns, no external
# I/O. The SHA-256 of this module is pinned in every frame's policyReferences
# and frame-built receipt, and serves as the rung-4 OPA interoperability oracle
# alongside lifecycle/src/frame-policy.js.
package re.acs.frame_gate

import rego.v1

bundle_version := "re-acs-frame-gate/1.0.0"

default allow := false

default disposition := "deny"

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
	input.vote.requiredQuorum > 0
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
