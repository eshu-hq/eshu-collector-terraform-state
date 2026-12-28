// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	// ErrStateEncrypted reports an OpenTofu client-side encrypted state file
	// that cannot be parsed without decryption keys.
	ErrStateEncrypted = errors.New("terraform state is encrypted (OpenTofu state encryption)")
	// ErrUnsupportedStateVersion reports a legacy or unsupported Terraform
	// state format version (anything other than v4).
	ErrUnsupportedStateVersion = errors.New("unsupported terraform state version")
)

// UnsupportedStateVersionError carries the detected state format version so
// callers can emit a structured state_version detail in terraform_state_warning.
type UnsupportedStateVersionError struct {
	Version int
}

// Error returns the unsupported state version error message.
func (e *UnsupportedStateVersionError) Error() string {
	return fmt.Sprintf("%s: version %d", ErrUnsupportedStateVersion.Error(), e.Version)
}

// Unwrap returns ErrUnsupportedStateVersion.
func (e *UnsupportedStateVersionError) Unwrap() error {
	return ErrUnsupportedStateVersion
}

// prescanStateHeader inspects top-level JSON keys before resource decoding to
// detect OpenTofu encrypted state files and legacy non-v4 state versions. It
// never retains or echoes encrypted_data or meta values. Malformed JSON returns
// nil so the streaming parser surfaces its canonical decode error.
func prescanStateHeader(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	token, err := decoder.Token()
	if err != nil {
		return nil
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil
	}

	var (
		encrypted       bool
		hasVersion      bool
		stateVersion    int
		hasModulesArray bool
	)

	for decoder.More() {
		keyTok, err := decoder.Token()
		if err != nil {
			return nil
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil
		}
		switch key {
		case "encrypted_data":
			nonEmpty, err := readNonEmptyJSONValue(decoder)
			if err != nil {
				return nil
			}
			if nonEmpty {
				encrypted = true
			}
		case "encryption_version":
			nonEmpty, err := readNonEmptyJSONValue(decoder)
			if err != nil {
				return nil
			}
			if nonEmpty {
				encrypted = true
			}
		case "meta":
			hasKeyProvider, err := scanMetaHasKeyProvider(decoder)
			if err != nil {
				return nil
			}
			if hasKeyProvider {
				encrypted = true
			}
		case "version":
			var num json.Number
			if err := decoder.Decode(&num); err != nil {
				return nil
			}
			if v, convErr := num.Int64(); convErr == nil {
				hasVersion = true
				stateVersion = int(v)
			}
		case "modules":
			tok, err := decoder.Token()
			if err != nil {
				return nil
			}
			if delim, isDelim := tok.(json.Delim); isDelim {
				if delim == '[' {
					hasModulesArray = true
				}
				if err := skipNested(decoder, delim); err != nil {
					return nil
				}
			}
		default:
			if err := skipValue(decoder); err != nil {
				return nil
			}
		}
	}
	if _, err := decoder.Token(); err != nil && !errors.Is(err, io.EOF) {
		return nil
	}

	if encrypted {
		return ErrStateEncrypted
	}
	if hasVersion && stateVersion != 4 {
		return &UnsupportedStateVersionError{Version: stateVersion}
	}
	if !hasVersion && hasModulesArray {
		return &UnsupportedStateVersionError{Version: 3}
	}
	return nil
}

func readNonEmptyJSONValue(decoder *json.Decoder) (bool, error) {
	tok, err := decoder.Token()
	if err != nil {
		return false, err
	}
	switch typed := tok.(type) {
	case nil:
		return false, nil
	case string:
		return strings.TrimSpace(typed) != "", nil
	case json.Number:
		return strings.TrimSpace(typed.String()) != "", nil
	case bool:
		return typed, nil
	case json.Delim:
		if err := skipNested(decoder, typed); err != nil {
			return false, err
		}
		return true, nil
	default:
		return true, nil
	}
}

func scanMetaHasKeyProvider(decoder *json.Decoder) (bool, error) {
	tok, err := decoder.Token()
	if err != nil {
		return false, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, nil
	}
	if delim != '{' {
		return false, skipNested(decoder, delim)
	}
	found := false
	for decoder.More() {
		keyTok, err := decoder.Token()
		if err != nil {
			return false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return false, fmt.Errorf("meta key must be a string")
		}
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "key_provider" || strings.HasPrefix(lower, "key_provider.") {
			found = true
		}
		if err := skipValue(decoder); err != nil {
			return false, err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return false, err
	}
	return found, nil
}
