// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

const (
	// maxListResponseBytes caps one paginated listing or API metadata response.
	maxListResponseBytes int64 = 1 << 20
	// maxListPages caps pagination across all remote backend list calls.
	maxListPages = 10
	// defaultBackendHTTPTimeout bounds per-request HTTP wall time.
	defaultBackendHTTPTimeout = 30 * time.Second
)

// StateReader is the backend-neutral interface for live remote Terraform state
// reads and discovery listings across s3, gcs, azurerm, and remote/cloud.
type StateReader interface {
	ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error)
	ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error)
}

// ScopeAwareStateReader is optionally implemented by a StateReader that binds
// per-target-scope auth envelopes (for example AWS central STS AssumeRole).
type ScopeAwareStateReader interface {
	ForTargetScope(scope TargetScope) StateReader
}

var skippedLockfilesTotal atomic.Int64

// SkippedLockfileCount returns the process-wide count of .tflock and
// .tfstate.backup objects skipped during remote prefix listings.
func SkippedLockfileCount() int64 {
	return skippedLockfilesTotal.Load()
}

// classifySkippedStateObjectKey reports whether a discovered remote object key
// must be excluded from state collection: blank keys, directory markers
// (trailing "/"), OpenTofu/Terraform lockfiles (*.tflock), and backup files
// (*.tfstate.backup). lockOrBackup is true specifically for .tflock and
// .tfstate.backup skips. Custom state object names without a .tfstate suffix
// are explicitly preserved.
func classifySkippedStateObjectKey(key string) (skip bool, lockOrBackup bool) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.HasSuffix(trimmed, "/") {
		return true, false
	}
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, ".tflock") || strings.HasSuffix(lower, ".tfstate.backup") {
		skippedLockfilesTotal.Add(1)
		return true, true
	}
	return false, false
}

// logSkippedStateObjects emits a structured debug log when .tflock or
// .tfstate.backup keys are skipped during a backend listing, recording only
// backend_kind and skipped_count (never bucket, container, or object names).
func logSkippedStateObjects(ctx context.Context, backend BackendKind, skippedCount int) {
	if skippedCount <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	LoggerFromContext(ctx).DebugContext(
		ctx,
		"skipped terraform state lock or backup objects during listing",
		slog.String("backend_kind", string(backend)),
		slog.Int("skipped_count", skippedCount),
	)
}

// noRedirectClient returns an HTTP client that never automatically follows 3xx
// redirects, preventing credential exfiltration to redirected hosts.
func noRedirectClient(custom *http.Client) *http.Client {
	if custom == nil {
		return transport.NoRedirectHTTPClient(defaultBackendHTTPTimeout)
	}
	cloned := *custom
	if cloned.Timeout <= 0 {
		cloned.Timeout = defaultBackendHTTPTimeout
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// resolveTrustedBaseEndpoint parses and trust-validates an optional backend
// endpoint override from the environment. It returns (nil, nil) when unset.
func resolveTrustedBaseEndpoint(provider, envName string, getenv func(string) string) (*url.URL, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv(envName))
	if raw == "" {
		return nil, nil
	}
	if _, err := transport.ParseBaseURL(provider, raw); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", envName, err)
	}
	trusted, err := validateEndpointTrust(raw, false)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", envName, err)
	}
	parsed, err := transport.ParseBaseURL(provider, trusted)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", envName, err)
	}
	return parsed, nil
}

// validateDownloadURL validates a state download URL (including presigned URLs
// carrying query parameters): scheme must be https (or loopback http for local
// tests), with no embedded userinfo and no instance-metadata/link-local target.
func validateDownloadURL(provider, rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%s download URL must not be blank", provider)
	}
	parsed, err := transport.ParseBaseURL(provider, trimmed)
	if err != nil {
		return nil, fmt.Errorf("%s download URL is invalid: %w", provider, err)
	}
	if parsed.User != nil || strings.Contains(parsed.Host, "@") {
		return nil, fmt.Errorf("%s download URL must not embed credentials", provider)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return nil, fmt.Errorf("%s download URL must name a host", provider)
	}
	if _, denied := metadataHosts[host]; denied {
		return nil, fmt.Errorf("%s download URL must not target instance metadata", provider)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return nil, fmt.Errorf("%s download URL must not target instance metadata", provider)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(host) {
			return nil, fmt.Errorf("%s download URL requires https", provider)
		}
	default:
		return nil, fmt.Errorf("%s download URL scheme must be https", provider)
	}
	return parsed, nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > limit {
		return nil, true, nil
	}
	return raw, false, nil
}

func redactSensitiveStrings(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, secret := range secrets {
		if trimmed := strings.TrimSpace(secret); trimmed != "" {
			msg = strings.ReplaceAll(msg, trimmed, "<redacted>")
		}
	}
	return errors.New(msg)
}

// MultiBackendReader dispatches live state reads and listings across S3, GCS,
// AzureRM, and HCP Terraform / TFE while keeping SourceReader compatibility.
type MultiBackendReader struct {
	S3      SourceReader
	GCS     StateReader
	AzureRM StateReader
	Remote  StateReader
}

// NewMultiBackendReader constructs the production multi-backend reader,
// trust-checking any explicitly configured backend endpoint environment
// overrides up front so misconfigured endpoints always fail closed.
func NewMultiBackendReader(getenv func(string) string, httpClient *http.Client) (*MultiBackendReader, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	s3Reader, err := NewHTTPS3Reader(getenv, httpClient)
	if err != nil {
		return nil, err
	}
	gcsReader, err := NewHTTPGCSReader(getenv, httpClient)
	if err != nil {
		return nil, err
	}
	azureReader, err := NewHTTPAzureRMReader(getenv, httpClient)
	if err != nil {
		return nil, err
	}
	tfeReader, err := NewHTTPTFEReader(getenv, httpClient)
	if err != nil {
		return nil, err
	}
	return &MultiBackendReader{
		S3:      s3Reader,
		GCS:     gcsReader,
		AzureRM: azureReader,
		Remote:  tfeReader,
	}, nil
}

// ForTargetScope binds per-scope credentials (such as AWS STS AssumeRole) while
// preserving all other backend readers unchanged.
func (m *MultiBackendReader) ForTargetScope(scope TargetScope) StateReader {
	if m == nil {
		return nil
	}
	s3Reader := m.S3
	if scopeAware, ok := m.S3.(ScopeAwareSourceReader); ok {
		s3Reader = scopeAware.ForScope(scope)
	}
	return &MultiBackendReader{
		S3:      s3Reader,
		GCS:     m.GCS,
		AzureRM: m.AzureRM,
		Remote:  m.Remote,
	}
}

// GetObject implements SourceReader by delegating to the S3 reader.
func (m *MultiBackendReader) GetObject(ctx context.Context, bucket, key, region string) (StateObject, error) {
	if m == nil || m.S3 == nil {
		return StateObject{}, fmt.Errorf("s3 state reader is not configured")
	}
	return m.S3.GetObject(ctx, bucket, key, region)
}

// ListKeys implements SourceReader by delegating to the S3 reader.
func (m *MultiBackendReader) ListKeys(ctx context.Context, bucket, region, prefix string) ([]string, error) {
	if m == nil || m.S3 == nil {
		return nil, fmt.Errorf("s3 state reader is not configured")
	}
	return m.S3.ListKeys(ctx, bucket, region, prefix)
}

// ReadState dispatches an exact candidate read to its backend reader.
func (m *MultiBackendReader) ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	if m == nil {
		return StateObject{}, fmt.Errorf("live state reader must not be nil")
	}
	switch normalizeBackendKind(string(candidate.State.BackendKind)) {
	case BackendS3:
		if m.S3 == nil {
			return StateObject{}, fmt.Errorf("s3 state reader is not configured")
		}
		return (sourceReaderAsStateReader{reader: m.S3}).ReadState(ctx, candidate)
	case BackendGCS:
		if m.GCS == nil {
			return StateObject{}, fmt.Errorf("gcs state reader is not configured")
		}
		return m.GCS.ReadState(ctx, candidate)
	case BackendAzureRM:
		if m.AzureRM == nil {
			return StateObject{}, fmt.Errorf("azurerm state reader is not configured")
		}
		return m.AzureRM.ReadState(ctx, candidate)
	case BackendRemote:
		if m.Remote == nil {
			return StateObject{}, fmt.Errorf("remote state reader is not configured")
		}
		return m.Remote.ReadState(ctx, candidate)
	default:
		return StateObject{}, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", candidate.State.BackendKind)
	}
}

// ListCandidates dispatches a discovery listing filter to its backend reader.
func (m *MultiBackendReader) ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	if m == nil {
		return nil, fmt.Errorf("live state reader must not be nil")
	}
	kind := normalizeBackendKind(string(filter.BackendKind))
	if kind == "" {
		kind = BackendS3
	}
	switch kind {
	case BackendS3:
		if m.S3 == nil {
			return nil, fmt.Errorf("s3 state reader is not configured")
		}
		return (sourceReaderAsStateReader{reader: m.S3}).ListCandidates(ctx, filter)
	case BackendGCS:
		if m.GCS == nil {
			return nil, fmt.Errorf("gcs state reader is not configured")
		}
		return m.GCS.ListCandidates(ctx, filter)
	case BackendAzureRM:
		if m.AzureRM == nil {
			return nil, fmt.Errorf("azurerm state reader is not configured")
		}
		return m.AzureRM.ListCandidates(ctx, filter)
	case BackendRemote:
		if m.Remote == nil {
			return nil, fmt.Errorf("remote state reader is not configured")
		}
		return m.Remote.ListCandidates(ctx, filter)
	default:
		return nil, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", filter.BackendKind)
	}
}

type sourceReaderAsStateReader struct {
	reader SourceReader
}

// ForTargetScope returns a reader scoped to the given TargetScope when supported.
func (a sourceReaderAsStateReader) ForTargetScope(scope TargetScope) StateReader {
	if scopeAware, ok := a.reader.(ScopeAwareSourceReader); ok {
		return sourceReaderAsStateReader{reader: scopeAware.ForScope(scope)}
	}
	return a
}

// ReadState reads one S3 state candidate, using conditional GET when supported.
func (a sourceReaderAsStateReader) ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	if normalizeBackendKind(string(candidate.State.BackendKind)) != BackendS3 {
		return StateObject{}, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", candidate.State.BackendKind)
	}
	bucket, key := splitS3Locator(candidate.State.Locator)
	if conditional, ok := a.reader.(ConditionalSourceReader); ok && candidate.IfNoneMatch != "" {
		return conditional.GetObjectIfNoneMatch(ctx, bucket, key, candidate.Region, candidate.IfNoneMatch)
	}
	return a.reader.GetObject(ctx, bucket, key, candidate.Region)
}

// ListCandidates lists S3 state candidates matching filter.
func (a sourceReaderAsStateReader) ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	kind := normalizeBackendKind(string(filter.BackendKind))
	if kind != "" && kind != BackendS3 {
		return nil, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", filter.BackendKind)
	}
	prefix := filter.Prefix
	if prefix == "" {
		prefix = filter.Key
	}
	keys, err := a.reader.ListKeys(ctx, filter.Bucket, filter.Region, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]DiscoveryCandidate, 0, len(keys))
	skippedLockOrBackup := 0
	defer func() {
		logSkippedStateObjects(ctx, BackendS3, skippedLockOrBackup)
	}()
	for _, key := range keys {
		if skip, lockOrBackup := classifySkippedStateObjectKey(key); skip {
			if lockOrBackup {
				skippedLockOrBackup++
			}
			continue
		}
		out = append(out, DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendS3,
				Locator:     "s3://" + filter.Bucket + "/" + strings.TrimLeft(key, "/"),
			},
			TargetScopeID: filter.TargetScopeID,
			Region:        filter.Region,
		})
	}
	return out, nil
}
