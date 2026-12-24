// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

// ResourceUse reports bounded cost for operator dashboards.
type ResourceUse struct {
	// MaxRecordsPerClaim bounds one claim's fact emission.
	MaxRecordsPerClaim int `json:"max_records_per_claim"`
	// MaxPayloadBytes bounds one emitted payload.
	MaxPayloadBytes int `json:"max_payload_bytes"`
	// ClaimTimeoutSeconds bounds one claim's wall time.
	ClaimTimeoutSeconds int `json:"claim_timeout_seconds"`
}

// DefaultResourceUse is this collector's starting bound. Tune it per source.
func DefaultResourceUse() ResourceUse {
	return ResourceUse{MaxRecordsPerClaim: 5000, MaxPayloadBytes: 65536, ClaimTimeoutSeconds: 300}
}
