// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// resolveTFEToken resolves a read-only HCP Terraform / TFE Bearer API token
// strictly from process environment variables in precedence order:
//  1. TF_TOKEN_<HOST> (dots -> "_", hyphens -> "__") — per-host first so
//     multi-host setups never send a global token to a host with its own token
//  2. ESHU_TFSTATE_TFE_TOKEN
//  3. TFE_TOKEN
//
// It never reads ~/.terraformrc or ~/.terraform.d/credentials.tfrc.json.
func resolveTFEToken(hostname string, getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	if host == "" {
		host = DefaultTFEHostname
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	hostEnv := strings.ReplaceAll(strings.ReplaceAll(host, "-", "__"), ".", "_")
	if tok := strings.TrimSpace(getenv("TF_TOKEN_" + hostEnv)); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(getenv("TF_TOKEN_" + strings.ToUpper(hostEnv))); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(getenv("ESHU_TFSTATE_TFE_TOKEN")); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(getenv("TFE_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", fmt.Errorf("no TFE API token configured: set TF_TOKEN_<HOST>, ESHU_TFSTATE_TFE_TOKEN, or TFE_TOKEN")
}
