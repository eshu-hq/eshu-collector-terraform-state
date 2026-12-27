// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// azureStorageScope requests read-only Azure Storage OAuth bearer tokens via
// Entra ID / Workload Identity / Managed Identity.
const azureStorageScope = "https://storage.azure.com/.default"

func (reader *HTTPAzureRMReader) bearerToken(ctx context.Context) (string, error) {
	reader.mu.Lock()
	cred := reader.Credential
	reader.mu.Unlock()
	if cred == nil {
		defaultCred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return "", fmt.Errorf("initialize Azure workload credential: %w", err)
		}
		reader.mu.Lock()
		if reader.Credential == nil {
			reader.Credential = defaultCred
		}
		cred = reader.Credential
		reader.mu.Unlock()
	}
	access, err := cred.GetToken(ctx, policy.TokenRequestOptions{
		Scopes: []string{azureStorageScope},
	})
	if err != nil {
		return "", fmt.Errorf("fetch Azure storage bearer token: %w", err)
	}
	token := strings.TrimSpace(access.Token)
	if token == "" {
		return "", fmt.Errorf("azure credential returned an empty access token")
	}
	return token, nil
}
