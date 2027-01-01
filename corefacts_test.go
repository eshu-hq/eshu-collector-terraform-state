// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"

	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

// coreTestAuthorization returns the trusted host-granted authorization
// snapshot for this collector's nine core-owned kinds, plus the reserved-kind
// inventory the tests play host with. The seven bare terraform_state_* kinds
// carry no dot namespace, so the harness only accepts them with exact
// CoreFacts coverage for this producer, version, collector kind, and schema
// (the host-granted-kind path in the SDK): every conformance.Run in this repo
// must pass both values along with PayloadSchemas matching manifest.yaml.
func coreTestAuthorization(t *testing.T) (*conformance.CoreFactContext, []string) {
	t.Helper()

	kinds := []string{
		FactKindStateSnapshot,
		FactKindStateResource,
		FactKindStateOutput,
		FactKindStateModule,
		FactKindStateProviderBinding,
		FactKindStateTagObservation,
		FactKindStateWarning,
		FactKindIncidentAppliedPagerDutyResource,
		FactKindIncidentAppliedAlertRoute,
	}
	facts := make([]conformance.CoreFactAuthorization, 0, len(kinds))
	for _, kind := range kinds {
		phase := "config_state_drift"
		if kind == FactKindIncidentAppliedPagerDutyResource || kind == FactKindIncidentAppliedAlertRoute {
			phase = "incident_routing_materialization"
		}
		facts = append(facts, conformance.CoreFactAuthorization{
			Kind:             kind,
			PayloadSchemaRef: kind,
			Emissions: []conformance.CoreFactEmission{
				{CollectorKind: CollectorKind, SchemaVersions: []string{"1.0.0"}},
			},
			ReducerPhases: []string{phase},
		})
	}
	reserved := make([]string, len(kinds))
	copy(reserved, kinds)
	return &conformance.CoreFactContext{
		ComponentID:      ComponentID,
		ComponentVersion: "0.3.1",
		Facts:            facts,
	}, reserved
}

func TestCoreTestAuthorizationReducerPhases(t *testing.T) {
	t.Parallel()

	ctx, _ := coreTestAuthorization(t)
	want := map[string]string{
		FactKindStateSnapshot:                    "config_state_drift",
		FactKindStateResource:                    "config_state_drift",
		FactKindStateOutput:                      "config_state_drift",
		FactKindStateModule:                      "config_state_drift",
		FactKindStateProviderBinding:             "config_state_drift",
		FactKindStateTagObservation:              "config_state_drift",
		FactKindStateWarning:                     "config_state_drift",
		FactKindIncidentAppliedPagerDutyResource: "incident_routing_materialization",
		FactKindIncidentAppliedAlertRoute:        "incident_routing_materialization",
	}
	if len(ctx.Facts) != len(want) {
		t.Fatalf("len(ctx.Facts) = %d, want %d", len(ctx.Facts), len(want))
	}
	for _, f := range ctx.Facts {
		wantPhase, ok := want[f.Kind]
		if !ok {
			t.Fatalf("unexpected fact kind %q", f.Kind)
		}
		if len(f.ReducerPhases) != 1 || f.ReducerPhases[0] != wantPhase {
			t.Errorf("kind %q reducer phases = %v, want [%s]", f.Kind, f.ReducerPhases, wantPhase)
		}
	}
}
