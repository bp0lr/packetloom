package context

import (
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func FuzzValidateCorrelationPolicies(f *testing.F) {
	f.Add("name", "request", "query", "account", "")
	f.Add("p", "response", "json", "", "user.id")
	f.Add("", "request", "header", "Authorization", "")
	f.Fuzz(func(t *testing.T, name, source, location, selectorName, path string) {
		_ = validateCorrelationPolicies([]model.ContextCorrelationPolicy{{
			Name: name,
			Selectors: []model.ContextSelector{{
				Source:   source,
				Location: location,
				Name:     selectorName,
				Path:     path,
			}},
		}})
	})
}

func FuzzLookupJSONSelector(f *testing.F) {
	f.Add("user.id", "a.b")
	f.Add("0", "")
	f.Add("items.0.id", "items.0")
	f.Fuzz(func(t *testing.T, raw, path string) {
		doc, err := decodeJSON([]byte(raw))
		if err != nil {
			return
		}
		_, _ = lookupJSONSelector(doc, path)
	})
}
