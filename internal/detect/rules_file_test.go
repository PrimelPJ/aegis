package detect

import (
	"reflect"
	"testing"
)

// The Docker image and "make run" load configs/rules.json, so that file must
// carry every rule in DefaultRules. If it falls behind, those deployments
// silently stop detecting things like MFA being disabled.
func TestShippedRulesFileMatchesDefaultRules(t *testing.T) {
	fromFile, err := LoadRules("../../configs/rules.json")
	if err != nil {
		t.Fatalf("load configs/rules.json: %v", err)
	}
	defaults := DefaultRules()

	have := map[string]Rule{}
	for _, r := range fromFile {
		have[r.ID] = r
	}
	for _, want := range defaults {
		got, ok := have[want.ID]
		if !ok {
			t.Errorf("configs/rules.json is missing default rule %q", want.ID)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("rule %q differs from DefaultRules:\n file:    %+v\n default: %+v", want.ID, got, want)
		}
	}
	if len(fromFile) != len(defaults) {
		t.Errorf("configs/rules.json has %d rules, DefaultRules has %d", len(fromFile), len(defaults))
	}
}
