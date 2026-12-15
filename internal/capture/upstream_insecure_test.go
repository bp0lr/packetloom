package capture

import (
	"testing"

	"github.com/packetloom/packetloom/internal/config"
)

func TestUpstreamInsecureDefaultsOn(t *testing.T) {
	if !OptionsFromConfig(&config.Config{}, nil, nil, nil).InsecureUpstream {
		t.Fatal("absent upstream_insecure must accept any upstream certificate")
	}
	off := false
	if OptionsFromConfig(&config.Config{UpstreamInsecure: &off}, nil, nil, nil).InsecureUpstream {
		t.Fatal("upstream_insecure=false must verify again")
	}
}
