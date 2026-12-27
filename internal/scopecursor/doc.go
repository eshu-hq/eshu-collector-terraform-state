// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package scopecursor implements the additive host-owned scope cursor wire
// contract shared across Eshu non-Git collector satellites (eshu-hq/eshu#13386).
//
// The host injects stored cursor state into Request.Config["host_scope_cursor"]
// when present and omits the key on cursor miss. Satellites extract and strip
// the key before strict config decoding, treat malformed injected state as a
// safe miss (never terminal), and emit an optional top-level "cursor" JSON
// object alongside collector.Result on complete, partial, or unchanged outcomes.
package scopecursor
