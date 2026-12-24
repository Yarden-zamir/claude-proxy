package recipe

import (
	"net/url"
	"regexp"
	"testing"
)

func TestProvidersAreCompleteAndSafeToOffer(t *testing.T) {
	slot := regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	seen := map[string]bool{}
	for _, provider := range Providers() {
		origin, err := url.Parse(provider.SignIn)
		if err != nil || origin.Scheme != "https" || origin.Scheme+"://"+origin.Host != provider.SignIn {
			t.Errorf("%s: signIn %q is no bare https origin", provider.ID, provider.SignIn)
		}
		if !slot.MatchString(provider.ID) || provider.Label == "" || seen[provider.ID] {
			t.Errorf("provider %q needs a unique slot ID and a label", provider.ID)
		}
		seen[provider.ID] = true
		for _, limit := range provider.Limits {
			if limit.Label == "" || limit.Used == "" || limit.Full <= 0 {
				t.Errorf("%s: incomplete limit %+v", provider.ID, limit)
			}
		}
	}
	if !seen["claude"] || !seen["codex"] {
		t.Error("the recipe must offer claude and codex")
	}
}
