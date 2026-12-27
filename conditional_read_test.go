// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"
)

const conditionalStateBody = `{"version":4,"serial":3,"lineage":"lin-cond","resources":[]}`

// conditionalServer serves one object. When the request carries If-None-Match
// equal to the quoted etag it answers statusOnMatch (304 by default); every
// other request is a plain 200 with the body and ETag header. It records the
// If-None-Match header and how many full bodies it served.
type conditionalServer struct {
	etag           string
	statusOnMatch  int
	sawIfNoneMatch atomic.Value
	bodies         atomic.Int32
	requests       atomic.Int32
}

func (server *conditionalServer) handler(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		server.requests.Add(1)
		got := r.Header.Get("If-None-Match")
		server.sawIfNoneMatch.Store(got)
		if got != "" && got == `"`+server.etag+`"` {
			status := server.statusOnMatch
			if status == 0 {
				status = http.StatusNotModified
			}
			w.WriteHeader(status)
			return
		}
		server.bodies.Add(1)
		w.Header().Set("ETag", `"`+server.etag+`"`)
		_, _ = w.Write([]byte(conditionalStateBody))
	}
}

func (server *conditionalServer) lastIfNoneMatch() string {
	value, _ := server.sawIfNoneMatch.Load().(string)
	return value
}

type conditionalBackend struct {
	name string
	// read performs one read of the backend's single object with the given
	// stored ETag against a fresh test server backed by server.
	read func(t *testing.T, server *conditionalServer, ifNoneMatch string) (StateObject, error)
}

func conditionalBackends() []conditionalBackend {
	return []conditionalBackend{
		{
			name: "s3",
			read: func(t *testing.T, server *conditionalServer, ifNoneMatch string) (StateObject, error) {
				ts := httptest.NewServer(server.handler("/env/terraform.tfstate"))
				t.Cleanup(ts.Close)
				reader := s3TestReader(ts)
				return reader.GetObjectIfNoneMatch(context.Background(), "bkt", "env/terraform.tfstate", "us-east-1", ifNoneMatch)
			},
		},
		{
			name: "gcs",
			read: func(t *testing.T, server *conditionalServer, ifNoneMatch string) (StateObject, error) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.URL.Path = "/obj"
					server.handler("/obj")(w, r)
				}))
				t.Cleanup(ts.Close)
				reader, err := NewHTTPGCSReader(func(key string) string {
					if key == GCSEndpointEnv {
						return ts.URL
					}
					return ""
				}, ts.Client())
				if err != nil {
					t.Fatalf("NewHTTPGCSReader() error = %v", err)
				}
				reader.TokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"})
				return reader.ReadState(context.Background(), DiscoveryCandidate{
					State:       StateKey{BackendKind: BackendGCS, Locator: "gs://bkt/env/terraform.tfstate"},
					IfNoneMatch: ifNoneMatch,
				})
			},
		},
		{
			name: "azurerm",
			read: func(t *testing.T, server *conditionalServer, ifNoneMatch string) (StateObject, error) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.URL.Path = "/obj"
					server.handler("/obj")(w, r)
				}))
				t.Cleanup(ts.Close)
				reader, err := NewHTTPAzureRMReader(func(key string) string {
					if key == AzureBlobEndpointEnv {
						return ts.URL
					}
					return ""
				}, ts.Client())
				if err != nil {
					t.Fatalf("NewHTTPAzureRMReader() error = %v", err)
				}
				reader.Credential = &staticAzureCredential{token: "t"}
				return reader.ReadState(context.Background(), DiscoveryCandidate{
					State:       StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://acct/ctr/env/terraform.tfstate"},
					IfNoneMatch: ifNoneMatch,
				})
			},
		},
		{
			name: "remote",
			read: func(t *testing.T, server *conditionalServer, ifNoneMatch string) (StateObject, error) {
				var ts *httptest.Server
				ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/api/v2/organizations/org/workspaces/ws":
						_, _ = w.Write([]byte(`{"data":{"id":"ws-1","attributes":{"name":"ws"}}}`))
					case "/api/v2/workspaces/ws-1/current-state-version":
						_, _ = w.Write([]byte(`{"data":{"id":"sv-101","attributes":{"hosted-state-download-url":"` + ts.URL + `/download/sv-101"}}}`))
					default:
						server.handler("/download/sv-101")(w, r)
					}
				}))
				t.Cleanup(ts.Close)
				reader, err := NewHTTPTFEReader(func(key string) string {
					switch key {
					case TFEEndpointEnv:
						return ts.URL
					case "ESHU_TFSTATE_TFE_TOKEN":
						return "tok"
					}
					return ""
				}, nil)
				if err != nil {
					t.Fatalf("NewHTTPTFEReader() error = %v", err)
				}
				return reader.ReadState(context.Background(), DiscoveryCandidate{
					State:       StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org/ws"},
					IfNoneMatch: ifNoneMatch,
				})
			},
		},
	}
}

// TestConditionalReadsSendQuotedETagAndHandle304 proves every HTTP backend
// sends the stored ETag as a quoted If-None-Match, returns NotModified with
// no body on 304, and reads in full when the ETag no longer matches.
func TestConditionalReadsSendQuotedETagAndHandle304(t *testing.T) {
	t.Parallel()

	for _, backend := range conditionalBackends() {
		t.Run(backend.name+"/match_is_304_without_body", func(t *testing.T) {
			t.Parallel()
			server := &conditionalServer{etag: "etag-1"}
			object, err := backend.read(t, server, "etag-1")
			if err != nil {
				t.Fatalf("read(match) error = %v", err)
			}
			if !object.NotModified || len(object.Body) != 0 || object.ETag != "etag-1" {
				t.Fatalf("object = %+v, want NotModified with no body and the stored ETag", object)
			}
			if got := server.lastIfNoneMatch(); got != `"etag-1"` {
				t.Fatalf("If-None-Match = %q, want the quoted stored ETag", got)
			}
			if server.bodies.Load() != 0 {
				t.Fatalf("bodies served = %d, want 0 on a 304", server.bodies.Load())
			}
		})
		t.Run(backend.name+"/changed_etag_reads_in_full", func(t *testing.T) {
			t.Parallel()
			server := &conditionalServer{etag: "etag-2"}
			object, err := backend.read(t, server, "etag-1")
			if err != nil {
				t.Fatalf("read(changed) error = %v", err)
			}
			if object.NotModified || string(object.Body) != conditionalStateBody || object.ETag != "etag-2" {
				t.Fatalf("object = %+v, want the full body with the new ETag", object)
			}
		})
		t.Run(backend.name+"/no_condition_sends_no_header", func(t *testing.T) {
			t.Parallel()
			server := &conditionalServer{etag: "etag-1"}
			if _, err := backend.read(t, server, ""); err != nil {
				t.Fatalf("read(unconditional) error = %v", err)
			}
			if got := server.lastIfNoneMatch(); got != "" {
				t.Fatalf("If-None-Match = %q, want none on an unconditional read", got)
			}
		})
		for _, status := range []int{http.StatusPreconditionFailed, http.StatusGone} {
			t.Run(backend.name+"/"+http.StatusText(status)+"_is_condition_failed", func(t *testing.T) {
				t.Parallel()
				server := &conditionalServer{etag: "etag-1", statusOnMatch: status}
				_, err := backend.read(t, server, "etag-1")
				if !errors.Is(err, ErrStateConditionFailed) {
					t.Fatalf("read(%d) error = %v, want ErrStateConditionFailed", status, err)
				}
			})
		}
	}
}

// TestUnconditional304IsNotTreatedAsNotModified proves a 304 to a request
// that sent no condition stays an ordinary unexpected-status error rather
// than silently reading as unchanged.
func TestUnconditional304IsNotTreatedAsNotModified(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer ts.Close()
	reader := s3TestReader(ts)
	object, err := reader.GetObject(context.Background(), "bkt", "env/terraform.tfstate", "us-east-1")
	if err == nil || object.NotModified {
		t.Fatalf("GetObject(unconditional 304) = (%+v, %v), want an error and no NotModified", object, err)
	}
}

// TestTFEStateVersionIDShortcutSkipsDownload proves a stored ETag equal to the
// current state version ID (the ETag fallback) is "unchanged" without any
// download request.
func TestTFEStateVersionIDShortcutSkipsDownload(t *testing.T) {
	t.Parallel()

	var downloads atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/organizations/org/workspaces/ws":
			_, _ = w.Write([]byte(`{"data":{"id":"ws-1","attributes":{"name":"ws"}}}`))
		case "/api/v2/workspaces/ws-1/current-state-version":
			_, _ = w.Write([]byte(`{"data":{"id":"sv-101","attributes":{"hosted-state-download-url":"` + ts.URL + `/download/sv-101"}}}`))
		default:
			downloads.Add(1)
			_, _ = w.Write([]byte(conditionalStateBody))
		}
	}))
	defer ts.Close()
	reader, err := NewHTTPTFEReader(func(key string) string {
		switch key {
		case TFEEndpointEnv:
			return ts.URL
		case "ESHU_TFSTATE_TFE_TOKEN":
			return "tok"
		}
		return ""
	}, nil)
	if err != nil {
		t.Fatalf("NewHTTPTFEReader() error = %v", err)
	}
	object, err := reader.ReadState(context.Background(), DiscoveryCandidate{
		State:       StateKey{BackendKind: BackendRemote, Locator: "tfe://app.terraform.io/org/ws"},
		IfNoneMatch: "sv-101",
	})
	if err != nil || !object.NotModified {
		t.Fatalf("ReadState(state version id match) = (%+v, %v), want NotModified", object, err)
	}
	if downloads.Load() != 0 {
		t.Fatalf("downloads = %d, want 0", downloads.Load())
	}
}

// TestAssumeRoleReaderImplementsConditionalRead proves the central
// assume-role S3 reader sends the condition too, so assume-role scopes never
// silently lose their conditional reads.
func TestAssumeRoleReaderImplementsConditionalRead(t *testing.T) {
	t.Parallel()

	reader := &HTTPS3Reader{}
	scoped := reader.ForScope(TargetScope{TargetScopeID: "a", RoleARN: "arn:aws:iam::123456789012:role/r"})
	if _, ok := scoped.(ConditionalSourceReader); !ok {
		t.Fatalf("scoped reader %T does not implement ConditionalSourceReader", scoped)
	}
	if _, ok := SourceReader(reader).(ConditionalSourceReader); !ok {
		t.Fatalf("HTTPS3Reader does not implement ConditionalSourceReader")
	}
}

// TestSourceReaderAdapterUsesConditionalReaderOnlyWhenAsked proves the S3
// adapter calls the conditional method when a condition is set and the plain
// method otherwise.
func TestSourceReaderAdapterUsesConditionalReaderOnlyWhenAsked(t *testing.T) {
	t.Parallel()

	reader := &recordingConditionalReader{}
	adapter := sourceReaderAsStateReader{reader: reader}
	candidate := DiscoveryCandidate{State: StateKey{BackendKind: BackendS3, Locator: "s3://b/k"}, Region: "us-east-1"}
	if _, err := adapter.ReadState(context.Background(), candidate); err != nil {
		t.Fatalf("ReadState(plain) error = %v", err)
	}
	candidate.IfNoneMatch = "e1"
	if _, err := adapter.ReadState(context.Background(), candidate); err != nil {
		t.Fatalf("ReadState(conditional) error = %v", err)
	}
	if strings.Join(reader.calls, ",") != "plain,conditional:e1" {
		t.Fatalf("calls = %v, want plain then conditional:e1", reader.calls)
	}
}

type recordingConditionalReader struct{ calls []string }

func (r *recordingConditionalReader) GetObject(_ context.Context, _, _, _ string) (StateObject, error) {
	r.calls = append(r.calls, "plain")
	return StateObject{Body: []byte(conditionalStateBody)}, nil
}

func (r *recordingConditionalReader) GetObjectIfNoneMatch(_ context.Context, _, _, _, etag string) (StateObject, error) {
	r.calls = append(r.calls, "conditional:"+etag)
	return StateObject{ETag: etag, NotModified: true}, nil
}

func (r *recordingConditionalReader) ListKeys(_ context.Context, _, _, _ string) ([]string, error) {
	return nil, nil
}
