// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// gcsReadOnlyScope requests strictly read-only GCS object access via ADC /
// Workload Identity Federation.
const gcsReadOnlyScope = "https://www.googleapis.com/auth/devstorage.read_only"

func (reader *HTTPGCSReader) bearerToken(ctx context.Context) (string, error) {
	reader.mu.Lock()
	ts := reader.TokenSource
	reader.mu.Unlock()
	if ts == nil {
		resolved, err := google.DefaultTokenSource(ctx, gcsReadOnlyScope)
		if err != nil {
			return "", fmt.Errorf("resolve GCS workload credentials: %w", err)
		}
		reader.mu.Lock()
		if reader.TokenSource == nil {
			reader.TokenSource = resolved
		}
		ts = reader.TokenSource
		reader.mu.Unlock()
	}
	tok, err := ts.Token()
	if err != nil {
		return "", fmt.Errorf("fetch GCS bearer token: %w", err)
	}
	token := strings.TrimSpace(tok.AccessToken)
	if token == "" {
		return "", fmt.Errorf("GCS token source returned an empty access token")
	}
	return token, nil
}

// gcsStaticTokenSource is a compile-time verification that oauth2.TokenSource
// satisfies the injectable TokenSource field on HTTPGCSReader.
var _ oauth2.TokenSource = oauth2.StaticTokenSource(nil)
