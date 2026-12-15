package api

import (
	"net/http"

	cfgpkg "github.com/packetloom/packetloom/internal/config"
)

type capabilitiesResponse struct {
	Features     []string `json:"features"`
	Auth         bool     `json:"auth"`
	Search       bool     `json:"search"`
	Context      bool     `json:"context"`
	Active       bool     `json:"active"`
	ConnectAgent bool     `json:"connect_agent"`
	TLS          bool     `json:"tls"`
	Limits       bool     `json:"limits"`
	NetworkGuard bool     `json:"network_guard"`
	Redaction    bool     `json:"redaction"`
	Scope        bool     `json:"scope"`
}

// handleCapabilities exposes the effective minimal feature surface. It is
// public and intentionally omits paths, projects, credentials, limits and
// build metadata.
func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if !allowMethod(w, r, http.MethodGet) {
		return
	}
	f := s.cfg.Features
	features := f.Names()
	if features == nil {
		features = []string{}
	}
	s.writeJSON(w, r, capabilitiesResponse{
		Features:     features,
		Auth:         f.Has(cfgpkg.FeatureAuth),
		Search:       f.Has(cfgpkg.FeatureSearch),
		Context:      f.Has(cfgpkg.FeatureContext),
		Active:       f.Has(cfgpkg.FeatureActive),
		ConnectAgent: f.Has(cfgpkg.FeatureConnectAgent),
		TLS:          f.Has(cfgpkg.FeatureTLS),
		Limits:       f.Has(cfgpkg.FeatureLimits),
		NetworkGuard: f.Has(cfgpkg.FeatureNetworkGuard),
		Redaction:    f.Has(cfgpkg.FeatureRedaction),
		Scope:        f.Has(cfgpkg.FeatureScope),
	})
}
