// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/eshu-hq/eshu-collector-terraform-state/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

func effectiveMaxResultBytes(opts runOptions) int {
	if opts.maxResultBytes > 0 {
		return opts.maxResultBytes
	}
	return int(paging.DefaultStdoutLimitBytes)
}

func marshalOutput(sdkStdio bool, result sdk.Result, cursorUpdate *scopecursor.Update) ([]byte, error) {
	var (
		payload []byte
		err     error
	)
	if sdkStdio {
		payload, err = scopecursor.MarshalResult(result, cursorUpdate)
	} else {
		payload, err = json.MarshalIndent(result, "", "  ")
	}
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

// marshalResultWithBudget marshals the wire payload after Result.Telemetry has
// been attached and enforces maxBytes. If attaching telemetry pushes the
// encoded payload over maxBytes, telemetry is dropped and the payload is
// re-marshaled so collected facts survive.
func (t *collectorTelemetry) marshalResultWithBudget(
	ctx context.Context,
	sdkStdio bool,
	result sdk.Result,
	cursorUpdate *scopecursor.Update,
	maxBytes int,
) ([]byte, error) {
	payload, err := marshalOutput(sdkStdio, result, cursorUpdate)
	if err != nil {
		return nil, &classifiedError{kind: errorKindEncodeFailed, cause: err}
	}
	if result.Telemetry == nil || maxBytes <= 0 || len(payload) <= maxBytes {
		return payload, nil
	}
	encodedWithTelemetry := len(payload)
	result.Telemetry = nil
	trimmed, err := marshalOutput(sdkStdio, result, cursorUpdate)
	if err != nil {
		return nil, &classifiedError{kind: errorKindEncodeFailed, cause: err}
	}
	if t != nil && t.logger != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		t.logger.WarnContext(
			context.WithoutCancel(ctx),
			"collector.telemetry_dropped_over_budget",
			slog.Int("encoded_bytes", encodedWithTelemetry),
			slog.Int("trimmed_bytes", len(trimmed)),
			slog.Int("max_result_bytes", maxBytes),
		)
	}
	return trimmed, nil
}
