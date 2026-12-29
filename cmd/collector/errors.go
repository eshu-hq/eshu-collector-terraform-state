// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"os"
	"strings"
)

// Closed error_kind tokens for stderr fatal lines, health snapshots, and
// canonical error logs. Raw err.Error() strings may carry local file paths or
// backend URLs and must never be written directly to stderr.
const (
	errorKindInvalidFlags             = "invalid_flags"
	errorKindInvalidRequest           = "invalid_request"
	errorKindInputOpenFailed          = "input_open_failed"
	errorKindReaderInitFailed         = "reader_init_failed"
	errorKindSchemaLoadFailed         = "schema_load_failed"
	errorKindClaimTimeout             = "claim_timeout"
	errorKindEncodeFailed             = "encode_failed"
	errorKindSeedFailed               = "seed_failed"
	errorKindTelemetryBootstrapFailed = "telemetry_bootstrap_failed"
	errorKindCollectionFailed         = "collection_failed"
)

type classifiedError struct {
	kind    string
	safeMsg string
	cause   error
}

func (e *classifiedError) Error() string {
	if e.safeMsg != "" {
		return e.safeMsg
	}
	return e.kind
}

func (e *classifiedError) Unwrap() error {
	return e.cause
}

func classifyErrorKind(err error) string {
	if err == nil {
		return ""
	}
	var ce *classifiedError
	if errors.As(err, &ce) && ce.kind != "" {
		return ce.kind
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "wall-time bound") {
		return errorKindClaimTimeout
	}
	if strings.Contains(strings.ToLower(err.Error()), "schema") {
		return errorKindSchemaLoadFailed
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return errorKindInputOpenFailed
	}
	return errorKindCollectionFailed
}
