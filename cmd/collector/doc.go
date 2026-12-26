// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package main is the terraform-state collector entrypoint: it serves the
// SDK stdio contract (claim in, facts out) by loading a state snapshot from
// the configured S3 locator and delegating parsing, redaction, and fact
// emission to the parent collector package.
package main
