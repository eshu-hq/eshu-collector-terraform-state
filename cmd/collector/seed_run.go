// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"errors"
	"io"
	"os"

	sdkseed "github.com/eshu-hq/eshu-sdk/collector/seed"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
)

// runSeed implements `collector seed --dest DIR [--image-ref REF@sha256:DIGEST]`
// through the shared SDK seed command: it installs this binary and the embedded
// manifest into DIR, stamping --image-ref (or COLLECTOR_IMAGE_REF when the flag
// is absent) into the manifest's artifact entry. A failure wraps the SDK's
// ErrUsage, ErrInvalidImageRef, or ErrManifestImage sentinels, and the error
// never echoes the image reference.
func runSeed(args []string, stdout io.Writer, getenv func(string) string) error {
	executable, err := os.Executable()
	if err != nil {
		return errors.New("seed: resolve own executable")
	}
	return sdkseed.Run(args, stdout, getenv, executable, collector.ManifestYAML)
}
