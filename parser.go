// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
)

const (
	// maxStateBytes caps one raw Terraform state stream to prevent unbounded decoding.
	maxStateBytes int64 = 32 << 20
	factSchemaV1        = "1.0.0"
)

// SourceWarning describes one non-fatal pre-parse warning emitted alongside
// the parsed state facts.
type SourceWarning struct {
	WarningKind string
	Reason      string
	Source      string
	Details     map[string]any
}

// ParseOptions configures streaming Terraform state parsing into redacted SDK facts.
type ParseOptions struct {
	Claim            sdk.Claim
	Source           StateKey
	SizeBytes        int64
	ETag             string
	ObservedAt       time.Time
	RedactionKey     RedactionKey
	RedactionRules   RedactionRuleSet
	SchemaResolver   ProviderSchemaResolver
	ExpectedLineage  string
	ExpectedSerial   int64
	ExpectIdentity   bool
	SourceWarnings   []SourceWarning
	MaxFactsPerClaim int
}

// Validate checks that ParseOptions supplies valid source, claim, and redaction posture.
func (o ParseOptions) Validate() error {
	if strings.TrimSpace(o.Claim.Scope.ID) == "" {
		return fmt.Errorf("claim scope id must not be blank")
	}
	if strings.TrimSpace(o.Claim.GenerationID) == "" {
		return fmt.Errorf("claim generation id must not be blank")
	}
	if strings.TrimSpace(string(o.Source.BackendKind)) == "" {
		return fmt.Errorf("terraform state backend_kind must not be blank")
	}
	if strings.TrimSpace(o.Source.Locator) == "" {
		return fmt.Errorf("terraform state locator must not be blank")
	}
	if o.ObservedAt.IsZero() {
		return fmt.Errorf("observed_at must not be zero")
	}
	if o.RedactionKey.IsZero() {
		return fmt.Errorf("redaction key must not be zero")
	}
	if strings.TrimSpace(o.RedactionRules.version) == "" {
		return fmt.Errorf("redaction rule set must not be uninitialized")
	}
	if o.SizeBytes < 0 {
		return fmt.Errorf("source size bytes must not be negative")
	}
	return nil
}

// ParseResult summarizes the facts and diagnostics produced by Parse.
type ParseResult struct {
	Facts             []sdk.Fact
	Lineage           string
	Serial            int64
	ResourceFacts     int64
	OutputFacts       int64
	ModuleFacts       int64
	WarningsByKind    map[string]int64
	RedactionsApplied map[string]int64
	ExceedsRecordCap  bool
}

type snapshotMetadata struct {
	FormatVersion    string
	TerraformVersion string
	Serial           int64
	Lineage          string
}

type limitedByteCounter struct {
	r     io.Reader
	count int64
	limit int64
}

// Read reads up to the configured byte ceiling and fails closed once exceeded.
func (c *limitedByteCounter) Read(p []byte) (int, error) {
	if c.count >= c.limit {
		return 0, fmt.Errorf("terraform state exceeds %d byte ceiling", c.limit-1)
	}
	remaining := c.limit - c.count
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.r.Read(p)
	c.count += int64(n)
	if c.count >= c.limit && err == nil {
		return n, fmt.Errorf("terraform state exceeds %d byte ceiling", c.limit-1)
	}
	return n, err
}

// Parse streams a Terraform state JSON reader into redacted, schema-validated SDK facts.
func Parse(ctx context.Context, reader io.Reader, options ParseOptions) (ParseResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ParseResult{}, err
	}
	if reader == nil {
		return ParseResult{}, fmt.Errorf("terraform state reader must not be nil")
	}
	if options.ObservedAt.IsZero() {
		options.ObservedAt = time.Now().UTC()
	} else {
		options.ObservedAt = options.ObservedAt.UTC()
	}
	if err := options.Validate(); err != nil {
		return ParseResult{}, err
	}

	counter := &limitedByteCounter{r: reader, limit: maxStateBytes + 1}
	rawState, err := io.ReadAll(counter)
	if err != nil {
		return ParseResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ParseResult{}, err
	}
	if err := prescanStateHeader(rawState); err != nil {
		return ParseResult{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(rawState))
	decoder.UseNumber()

	parser := stateParser{
		ctx:            ctx,
		decoder:        decoder,
		options:        options,
		warningsByKind: map[string]int64{},
		redactions:     map[string]int64{},
		seenFacts:      map[string]sdk.Fact{},
	}
	if err := parser.addSourceWarnings(options.SourceWarnings); err != nil {
		return ParseResult{}, err
	}
	if err := parser.parse(); err != nil {
		return ParseResult{}, err
	}
	if parser.options.SizeBytes == 0 && counter.count > 0 {
		parser.options.SizeBytes = counter.count
	}
	if parser.exceedsRecordCap {
		return ParseResult{
			Lineage:          parser.snapshot.Lineage,
			Serial:           parser.snapshot.Serial,
			ExceedsRecordCap: true,
		}, nil
	}

	facts := make([]sdk.Fact, 0, len(parser.bodyFacts)+1)
	facts = append(facts, parser.snapshotFact())
	facts = append(facts, parser.bodyFacts...)

	return ParseResult{
		Facts:             facts,
		Lineage:           parser.snapshot.Lineage,
		Serial:            parser.snapshot.Serial,
		ResourceFacts:     parser.resourceFacts,
		OutputFacts:       parser.outputFacts,
		ModuleFacts:       parser.moduleFacts,
		WarningsByKind:    parser.warningsByKind,
		RedactionsApplied: parser.redactions,
	}, nil
}

type stateParser struct {
	ctx                    context.Context
	decoder                *json.Decoder
	options                ParseOptions
	snapshot               snapshotMetadata
	bodyFacts              []sdk.Fact
	seenFacts              map[string]sdk.Fact
	resourceFacts          int64
	outputFacts            int64
	moduleFacts            int64
	warningsByKind         map[string]int64
	redactions             map[string]int64
	compositeWarnings      map[compositeAttributeWarningKey]*compositeAttributeWarningSummary
	uncoveredResourceTypes map[string]int64
	exceedsRecordCap       bool
}

func (p *stateParser) parse() error {
	token, err := p.decoder.Token()
	if err != nil {
		return fmt.Errorf("read terraform state object: %w", err)
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("terraform state root must be an object")
	}

	for p.decoder.More() {
		if err := p.checkContext(); err != nil {
			return err
		}
		token, err := p.decoder.Token()
		if err != nil {
			return fmt.Errorf("read terraform state key: %w", err)
		}
		key, ok := token.(string)
		if !ok {
			return fmt.Errorf("terraform state object key must be a string")
		}
		if err := p.readField(key); err != nil {
			return err
		}
	}
	if _, err := p.decoder.Token(); err != nil {
		return fmt.Errorf("close terraform state object: %w", err)
	}
	if err := p.checkContext(); err != nil {
		return err
	}
	if err := expectEOF(p.decoder); err != nil {
		return err
	}
	if err := p.flushUncoveredProviderWarnings(); err != nil {
		return err
	}
	if err := p.flushCompositeAttributeWarnings(); err != nil {
		return err
	}
	return p.validateSnapshotIdentity()
}

func (p *stateParser) readField(key string) error {
	if err := p.checkContext(); err != nil {
		return err
	}
	switch key {
	case "format_version":
		return p.decoder.Decode(&p.snapshot.FormatVersion)
	case "terraform_version":
		return p.decoder.Decode(&p.snapshot.TerraformVersion)
	case "serial":
		return p.decoder.Decode(&p.snapshot.Serial)
	case "lineage":
		return p.decoder.Decode(&p.snapshot.Lineage)
	case "outputs":
		return p.readOutputs()
	case "resources":
		return p.readResources()
	default:
		return skipValue(p.decoder)
	}
}

func (p *stateParser) validateSnapshotIdentity() error {
	if p.snapshot.Serial < 0 {
		return fmt.Errorf("terraform state serial must not be negative")
	}
	if strings.TrimSpace(p.snapshot.Lineage) == "" {
		return ErrStateMissingIdentity
	}
	if p.options.ExpectIdentity {
		if p.snapshot.Lineage != p.options.ExpectedLineage {
			return fmt.Errorf("terraform state lineage %q does not match expected lineage %q", p.snapshot.Lineage, p.options.ExpectedLineage)
		}
		if p.snapshot.Serial != p.options.ExpectedSerial {
			return fmt.Errorf("terraform state serial %d does not match expected serial %d", p.snapshot.Serial, p.options.ExpectedSerial)
		}
	}
	return nil
}

func (p *stateParser) snapshotFact() sdk.Fact {
	backendKind := normalizedBackendKind(p.options.Source.BackendKind)
	locatorHash := ScopeLocatorHash(p.options.Source.BackendKind, p.options.Source.Locator)
	payload := map[string]any{
		"format_version":    p.snapshot.FormatVersion,
		"terraform_version": p.snapshot.TerraformVersion,
		"serial":            p.snapshot.Serial,
		"lineage":           p.snapshot.Lineage,
		"backend_kind":      backendKind,
		"locator_hash":      locatorHash,
		"source_size_bytes": p.options.SizeBytes,
	}
	if strings.TrimSpace(p.options.ETag) != "" {
		payload["etag"] = p.options.ETag
	}
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeTerraformStateSnapshot(tfstatev1.Snapshot{
			Lineage:          stringPtr(p.snapshot.Lineage),
			Serial:           int64Ptr(p.snapshot.Serial),
			BackendKind:      stringPtr(backendKind),
			LocatorHash:      stringPtr(locatorHash),
			FormatVersion:    stringPtr(p.snapshot.FormatVersion),
			TerraformVersion: stringPtr(p.snapshot.TerraformVersion),
			SourceSizeBytes:  int64Ptr(p.options.SizeBytes),
			ETag:             optionalStringPtr(p.options.ETag),
		})
	})
	return p.buildFact(FactKindStateSnapshot, "snapshot", payload, locatorHash, nil)
}

func (p *stateParser) emitBodyFact(fact sdk.Fact) error {
	if err := p.checkContext(); err != nil {
		return err
	}
	if p.exceedsRecordCap {
		return nil
	}
	dedupeKey := fact.Kind + "\x00" + fact.StableKey
	if existing, ok := p.seenFacts[dedupeKey]; ok {
		existingJSON, errA := json.Marshal(existing.Payload)
		incomingJSON, errB := json.Marshal(fact.Payload)
		if errA == nil && errB == nil && string(existingJSON) == string(incomingJSON) {
			return nil
		}
		return fmt.Errorf("duplicate fact %q with conflicting payload at stable_key %q", fact.Kind, fact.StableKey)
	}
	if p.options.MaxFactsPerClaim > 0 && len(p.bodyFacts)+2 > p.options.MaxFactsPerClaim {
		p.exceedsRecordCap = true
		return nil
	}
	p.seenFacts[dedupeKey] = fact
	p.bodyFacts = append(p.bodyFacts, fact)
	return nil
}

func (p *stateParser) buildFact(
	kind string,
	stableKeySuffix string,
	payload map[string]any,
	sourceRecordID string,
	redactions []sdk.Redaction,
) sdk.Fact {
	key := kind + ":" + stableKeySuffix
	return sdk.Fact{
		Kind:             kind,
		SchemaVersion:    factSchemaV1,
		StableKey:        key,
		SourceConfidence: sdk.SourceConfidenceObserved,
		ObservedAt:       p.options.ObservedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem,
			ScopeID:      p.options.Claim.Scope.ID,
			GenerationID: p.options.Claim.GenerationID,
			FactKey:      key,
			URI:          sourceURI(p.options.Source),
			RecordID:     sourceRecordID,
		},
		Payload:    payload,
		Redactions: redactions,
	}
}

func (p *stateParser) checkContext() error {
	if p.ctx == nil {
		return nil
	}
	return p.ctx.Err()
}
