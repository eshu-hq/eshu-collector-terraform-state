// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/health"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
)

type sdkRequest struct {
	ProtocolVersion string            `json:"protocol_version"`
	Claim           sdk.Claim         `json:"claim"`
	Contract        sdk.Contract      `json:"contract"`
	Config          map[string]any    `json:"config,omitempty"`
	TraceContext    *sdk.TraceContext `json:"trace_context,omitempty"`
}

func main() {
	if err := runWithOptions(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, runOptions{now: time.Now}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "collector: %s\n", classifyErrorKind(err))
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	return runAt(args, stdin, stdout, stderr, time.Now)
}

// runAt is run with an injectable clock so the 24h cursor backstop is testable.
func runAt(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, now func() time.Time) error {
	return runWithOptions(args, stdin, stdout, stderr, runOptions{
		now:                    now,
		disableGlobalProviders: true,
	})
}

func runWithOptions(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, opts runOptions) error {
	if opts.now == nil {
		opts.now = time.Now
	}
	if len(args) > 0 && args[0] == "seed" {
		if err := runSeed(args[1:], stdout, os.Getenv); err != nil {
			return &classifiedError{kind: errorKindSeedFailed, cause: err}
		}
		return nil
	}
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	inputPath := flags.String("input", "testdata/complete.json", "source JSON input file")
	sourceURI := flags.String("source-uri", "https://example.invalid/source/terraform-state", "credential-free source URI")
	previousDigest := flags.String("previous-digest", "", "previous report digest for unchanged detection")
	maxRecords := flags.Int("max-records", 0, "max records per claim (0 selects the default bound)")
	maxPayloadBytes := flags.Int("max-payload-bytes", 0, "max payload bytes per fact (0 selects the default bound)")
	claimTimeoutSeconds := flags.Int("claim-timeout-seconds", 0, "claim timeout in seconds (0 selects the default bound)")
	sdkStdio := flags.Bool("sdk-stdio", false, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		return &classifiedError{kind: errorKindInvalidFlags, cause: err}
	}
	if *maxRecords < 0 || *maxPayloadBytes < 0 || *claimTimeoutSeconds < 0 {
		return &classifiedError{
			kind:    errorKindInvalidFlags,
			safeMsg: "limits must be non-negative (0 selects defaults)",
		}
	}
	limits := collector.DefaultResourceUse()
	if *maxRecords > 0 {
		limits.MaxRecordsPerClaim = *maxRecords
	}
	if *maxPayloadBytes > 0 {
		limits.MaxPayloadBytes = *maxPayloadBytes
	}
	if *claimTimeoutSeconds > 0 {
		limits.ClaimTimeoutSeconds = *claimTimeoutSeconds
	}
	monitor := health.NewMonitor(collector.DefaultResourceUse())
	var result sdk.Result
	var plan stdioPlan
	var err error
	mode := modeLocalFlags
	backendKind := string(collector.BackendLocal)
	telemetryReq := sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           demoClaim(),
	}
	if *sdkStdio {
		plan, err = parseSDKStdioAt(stdin, opts.now().UTC())
		if err != nil {
			err = &classifiedError{kind: errorKindInvalidRequest, cause: err}
		} else {
			limits = plan.limits
			telemetryReq = sdk.Request{
				ProtocolVersion: plan.protocolVersion,
				Claim:           plan.claim,
				Contract:        plan.contract,
				TraceContext:    plan.traceContext,
			}
			if plan.live {
				mode = modeStdioLive
				backendKind = liveBackendKind(plan.liveConfig)
			} else {
				mode = modeStdioFile
				backendKind = string(collector.BackendLocal)
			}
		}
	}
	var telRT *collectorTelemetry
	var telCtx, collectCtx context.Context
	if err == nil {
		telCtx, telRT = bootstrapTelemetry(context.Background(), stderr, telemetryReq, opts)
		spanCtx, collectSpan := telRT.startCollectSpan(telCtx, mode, backendKind)
		collectCtx = spanCtx
		if *sdkStdio {
			plan.cursor.logStart(collectCtx, telRT.logger)
		}
		readCtx, readSpan := telRT.startReadSpan(collectCtx, mode, backendKind)
		readStart := time.Now()
		if *sdkStdio {
			result, err = runWithTimeoutContext(readCtx, func(workCtx context.Context) (sdk.Result, error) {
				return collectStdioPlanContext(workCtx, plan)
			}, limits)
		} else {
			result, err = runWithTimeoutContext(readCtx, func(context.Context) (sdk.Result, error) {
				return collectLocalFlags(*inputPath, *sourceURI, *previousDigest, limits)
			}, limits)
		}
		readDuration := time.Since(readStart)
		telRT.observeRun(collectCtx, collectSpan, readSpan, mode, backendKind, readDuration, result, err)
		if err == nil {
			telRT.finalize(telCtx, &result)
		} else {
			telRT.finalize(telCtx, nil)
		}
	}
	monitor.SetResource(limits)
	if err != nil {
		monitor.ObserveFailure(classifyErrorKind(err))
		snapshot, resource := monitor.Snapshot()
		logHealth(stderr, snapshot, resource)
		return err
	}
	// Only Complete/Partial outcomes record LastSuccessAt and update the
	// tracked revision digest; Terminal observes as failure and Unchanged
	// leaves the previous good state untouched.
	digest := ""
	if result.State == sdk.ResultComplete || result.State == sdk.ResultPartial {
		if hint := strings.TrimSpace(result.Generation.FreshnessHint); hint != "" {
			digest = hint
		} else {
			for _, fact := range result.Facts {
				if fact.Kind == collector.FactKindStateSnapshot {
					digest = fact.StableKey
				}
			}
		}
	}
	if result.State == sdk.ResultTerminal {
		monitor.ObserveFailure(stdio.TerminalCause(result))
	} else if digest != "" {
		monitor.ObserveSuccess(digest, time.Now().UTC())
	}
	logBlockingWarnings(stderr, result)
	// The cursor decision line and any telemetry-budget warning precede the
	// health snapshot so the health line stays the last stderr line.
	var cursorUpdate *scopecursor.Update
	if *sdkStdio {
		cursorUpdate = plan.cursor.finish(collectCtx, telRT.logger, result)
	}
	payload, encodeErr := telRT.marshalResultWithBudget(
		telCtx,
		*sdkStdio,
		result,
		cursorUpdate,
		effectiveMaxResultBytes(opts),
	)
	if encodeErr != nil {
		monitor.ObserveFailure(classifyErrorKind(encodeErr))
		snapshot, resource := monitor.Snapshot()
		logHealth(stderr, snapshot, resource)
		return encodeErr
	}
	snapshot, resource := monitor.Snapshot()
	logHealth(stderr, snapshot, resource)
	n, writeErr := stdout.Write(payload)
	if writeErr != nil {
		return &classifiedError{kind: errorKindEncodeFailed, cause: writeErr}
	}
	if n != len(payload) {
		return &classifiedError{kind: errorKindEncodeFailed, cause: io.ErrShortWrite}
	}
	return nil
}

func logBlockingWarnings(stderr io.Writer, result sdk.Result) {
	for _, fact := range result.Facts {
		if fact.Kind != collector.FactKindStateWarning {
			continue
		}
		kind := fact.Payload["warning_kind"]
		if kind != collector.WarningKindMissingIdentity &&
			kind != collector.WarningKindStateMissing &&
			kind != collector.WarningKindUnsupportedEncryptedState &&
			kind != collector.WarningKindUnsupportedStateVersion {
			continue
		}
		line, err := json.Marshal(map[string]any{
			"warning_kind":  fact.Payload["warning_kind"],
			"reason":        fact.Payload["reason"],
			"severity":      fact.Payload["severity"],
			"actionability": fact.Payload["actionability"],
			"source":        fact.Payload["source"],
		})
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(stderr, "collector warning: %s\n", line)
	}
}

func logHealth(stderr io.Writer, snapshot health.Health, resource collector.ResourceUse) {
	// Error and digest strings here never carry credentials: collection
	// errors never echo URIs or payloads, and digests are opaque hashes.
	keyMode := "configured"
	if collector.IsDefaultRedactionKeyEphemeral() {
		keyMode = "ephemeral"
	}
	line, err := json.Marshal(map[string]any{
		"health":                     snapshot,
		"resource":                   resource,
		"redaction_key_mode":         keyMode,
		"redaction_rule_set_version": collector.DefaultRedactionRuleSet().Version(),
	})
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(stderr, "collector health: %s\n", line)
}

func collectLocalFlags(inputPath, sourceURI, previousDigest string, limits collector.ResourceUse) (sdk.Result, error) {
	file, err := os.Open(inputPath) // #nosec G304 -- inputPath is the operator --input CLI flag naming a local file, never request-derived
	if err != nil {
		return sdk.Result{}, &classifiedError{kind: errorKindInputOpenFailed, cause: err}
	}
	defer func() { _ = file.Close() }()
	claim := demoClaim()
	opts := collector.CollectOptions{
		ObservedAt:     time.Now().UTC(),
		SourceURI:      sourceURI,
		PreviousDigest: previousDigest,
		BackendKind:    collector.BackendLocal,
		Locator:        inputPath,
		Limits:         limits,
	}
	result, err := collector.Collect(claim, file, opts)
	if errors.Is(err, collector.ErrStateMissingIdentity) {
		return collector.MissingIdentityPartialResult(claim, opts)
	}
	return result, err
}

// runWithTimeout bounds one claim's wall time whatever the entry mode: a
// collection that outruns limits.ClaimTimeoutSeconds fails the run instead
// of emitting late evidence. Limits reaching here always carry a positive
// timeout (flag parsing and nestedLimits default per field), so the bound
// is never accidentally zero.
func runWithTimeout(work func() (sdk.Result, error), limits collector.ResourceUse) (sdk.Result, error) {
	return runWithTimeoutContext(context.Background(), func(context.Context) (sdk.Result, error) {
		return work()
	}, limits)
}

func runWithTimeoutContext(ctx context.Context, work func(context.Context) (sdk.Result, error), limits collector.ResourceUse) (sdk.Result, error) {
	type outcome struct {
		result sdk.Result
		err    error
	}
	timeout := time.Duration(limits.ClaimTimeoutSeconds) * time.Second
	workCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan outcome, 1)
	go func() {
		result, err := work(workCtx)
		done <- outcome{result: result, err: err}
	}()
	select {
	case finished := <-done:
		return finished.result, finished.err
	case <-workCtx.Done():
		return sdk.Result{}, &classifiedError{
			kind:    errorKindClaimTimeout,
			safeMsg: fmt.Sprintf("claim wall-time bound of %d seconds exceeded", limits.ClaimTimeoutSeconds),
		}
	}
}

// stdioPlan is a parsed SDK host request: everything parseSDKStdio learns
// from stdin before the wall-time bound starts covering the collection.
type stdioPlan struct {
	protocolVersion string
	contract        sdk.Contract
	traceContext    *sdk.TraceContext
	inputPath       string
	live            bool
	liveConfig      collector.LiveConfig
	sourceURI       string
	previousDigest  string
	limits          collector.ResourceUse
	claim           sdk.Claim
	cursor          cursorClaim
	now             time.Time
}

// liveReaderFactory builds the S3 reader for live plans. The default
// honors the AWS_S3_ENDPOINT operator override (MinIO/offline) with the
// endpoint-trust gate and otherwise signs against the regional endpoints
// with ambient workload credentials; tests substitute a fake. A
// misconfigured endpoint fails the claim closed instead of misdirecting
// signed reads.
var liveReaderFactory = func() (collector.SourceReader, error) {
	return collector.NewMultiBackendReader(os.Getenv, nil)
}

// parseSDKStdio decodes and validates one collector SDK host request. It
// performs no collection itself so run() can report the effective limits
// and enforce their wall-time bound around the collect step.
func parseSDKStdio(stdin io.Reader) (stdioPlan, error) {
	return parseSDKStdioAt(stdin, time.Now().UTC())
}

// parseSDKStdioAt is parseSDKStdio with an explicit claim clock.
func parseSDKStdioAt(stdin io.Reader, now time.Time) (stdioPlan, error) {
	var request sdkRequest
	if err := stdio.DecodeRequest(stdin, &request); err != nil {
		return stdioPlan{}, err
	}
	if err := stdio.RequireProtocol(request.ProtocolVersion, sdk.ProtocolVersionV1Alpha1); err != nil {
		return stdioPlan{}, err
	}
	// The host cursor is stripped before any strict config decoding. A
	// malformed or oversized cursor fails open to a full scan (never
	// terminal); run() logs the closed reason on stderr.
	cursorState, cursorFound, config, invalidReason := scopecursor.ExtractFromConfig(request.Config)
	request.Config = config
	// A present source.input keeps the file path; a live activation
	// (discovery/target_scopes, no input) resolves and fetches S3 state
	// at claim time. Anything else fails closed with the missing-input
	// error so a misconfigured host cannot silently emit the placeholder.
	inputPath, present, err := nestedOptionalString(request.Config, "source", "input")
	if err != nil {
		return stdioPlan{}, err
	}
	plan := stdioPlan{limits: collector.DefaultResourceUse()}
	if !present || strings.TrimSpace(inputPath) == "" {
		if !collector.HasLiveDiscovery(request.Config) {
			return stdioPlan{}, fmt.Errorf("config %q missing", "source.input")
		}
		liveConfig, err := collector.ParseLiveConfig(request.Config)
		if err != nil {
			return stdioPlan{}, err
		}
		plan.live = true
		plan.liveConfig = liveConfig
	} else {
		plan.inputPath = inputPath
	}
	// A missing key falls back to the placeholder; a present-but-malformed
	// value fails closed instead of silently emitting against the placeholder.
	sourceURI, present, err := nestedOptionalString(request.Config, "source", "sourceURI")
	if err != nil {
		return stdioPlan{}, err
	}
	if !present || strings.TrimSpace(sourceURI) == "" {
		sourceURI = "https://example.invalid/source/terraform-state"
	}
	previousDigest, _, err := nestedOptionalString(request.Config, "freshness", "previousDigest")
	if err != nil {
		return stdioPlan{}, err
	}
	limits, err := nestedLimits(request.Config)
	if err != nil {
		return stdioPlan{}, err
	}
	claim := request.Claim
	if strings.TrimSpace(claim.GenerationID) == "" {
		claim.GenerationID = "generation-1"
	}
	plan.protocolVersion = request.ProtocolVersion
	plan.contract = request.Contract
	plan.traceContext = request.TraceContext
	plan.sourceURI = sourceURI
	plan.previousDigest = previousDigest
	plan.limits = limits
	plan.claim = claim
	plan.now = now
	plan.cursor = newCursorClaim(cursorState, cursorFound, invalidReason, request.Config, claim.Scope.ID, now)
	if cursorFound {
		// A valid host cursor owns the unchanged decision: the static
		// digest must not hide a backstop, guard, or lineage change. Without
		// a valid cursor the static freshness.previousDigest applies as before.
		plan.previousDigest = ""
	}
	return plan, nil
}

// collectStdioPlanContext runs one parsed request under the caller's context
// and wall-time bound.
func collectStdioPlanContext(ctx context.Context, plan stdioPlan) (sdk.Result, error) {
	observedAt := plan.now
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	observedAt = observedAt.UTC()
	if plan.live {
		reader, err := liveReaderFactory()
		if err != nil {
			return sdk.Result{}, &classifiedError{kind: errorKindReaderInitFailed, cause: err}
		}
		return collector.CollectLive(
			ctx,
			plan.claim,
			plan.liveConfig,
			reader,
			collector.CollectOptions{
				ObservedAt:     observedAt,
				SourceURI:      plan.sourceURI,
				PreviousDigest: plan.previousDigest,
				Limits:         plan.limits,
				Prior:          plan.cursor.prior,
				CursorObs:      plan.cursor.obs,
			},
		)
	}
	file, err := os.Open(plan.inputPath)
	if err != nil {
		return sdk.Result{}, &classifiedError{kind: errorKindInputOpenFailed, cause: err}
	}
	defer func() { _ = file.Close() }()
	opts := collector.CollectOptions{
		ObservedAt:     observedAt,
		SourceURI:      plan.sourceURI,
		PreviousDigest: plan.previousDigest,
		BackendKind:    collector.BackendLocal,
		Locator:        plan.inputPath,
		Limits:         plan.limits,
		Prior:          plan.cursor.prior,
		CursorObs:      plan.cursor.obs,
	}
	result, err := collector.Collect(plan.claim, file, opts)
	if errors.Is(err, collector.ErrStateMissingIdentity) {
		return collector.MissingIdentityPartialResult(plan.claim, opts)
	}
	return result, err
}
