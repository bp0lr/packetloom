package agentops

import (
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func FuzzNormalizeReplayMutations(f *testing.F) {
	f.Add("X-Test", "value", "query", "1", "/path")
	f.Add("x-test", "", "", "", "")
	f.Fuzz(func(t *testing.T, headerName, headerValue, queryKey, queryValue, path string) {
		mutations := model.ReplayMutations{
			HeadersSet: map[string]string{headerName: headerValue},
			QuerySet:   map[string]string{queryKey: queryValue},
			Path:       path,
		}
		_ = normalizeReplayMutations(mutations)
	})
}
