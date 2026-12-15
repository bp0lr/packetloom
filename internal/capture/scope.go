package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// HostPort is an explicit host+port authorization. Host is an exact DNS name or
// IP literal; wildcards are not allowed. The list is opt-in: it only restricts
// when the project declares it, and then the port is mandatory and the match
// is exact.
type HostPort struct {
	Host string
	Port int
}

// ProjectScope is a project's opt-in destination policy, derived from the
// validated configuration. The lists are independent: empty means
// "unrestricted" and, if both are empty, the project allows any destination.
// AllowedHosts limits exact host+port; AllowedCIDRs limits IPs (literals or
// DNS-resolved) to the declared networks, without range classification. If
// both are present the destination must satisfy both (AND).
type ProjectScope struct {
	ProjectID    string
	AllowedHosts []HostPort
	AllowedCIDRs []netip.Prefix
	// AllowPrivate allows loopback/link-local/private destinations when the
	// project declares no lists. With explicit lists it does not apply: the
	// lists govern.
	AllowPrivate bool
}

// Resolver abstracts DNS resolution for boundary tests. The default
// implementation uses net.DefaultResolver with the context deadline.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ScopeChecker validates HTTP(S)/WS(S) destinations against the project policy.
//
// Semantics (opt-in filters):
//   - Unknown project, invalid host or out-of-range port are always rejected,
//     even when no lists are declared.
//   - Empty allowed_hosts does not restrict host or port: public, private,
//     loopback, link-local, CGNAT and lab destinations are admitted.
//   - Non-empty allowed_hosts requires an exact host+port match
//     (case-insensitive, no trailing dot, no wildcards).
//   - Empty allowed_cidrs does not restrict addresses. Non-empty restricts ALL
//     destination IPs, both literals and DNS answers, with no special-use
//     range exceptions.
//   - If both lists are present, the destination must match host+port and
//     also fall within an allowed CIDR (AND). An IP literal does not skip
//     CIDRs.
//   - DNS resolution happens once and the dial uses exactly the approved IPs
//     (see Dialer), avoiding rebinding between check and connection.
type ScopeChecker struct {
	projects map[string]*projectPolicy
	resolver Resolver
}

type projectPolicy struct {
	hosts        map[string]map[int]struct{} // canonical host -> ports
	cidrs        []netip.Prefix
	allowPrivate bool
}

// filtersPrivate: only an ALLOW ALL project (no lists) without allow_private
// filters private destinations.
func (p *projectPolicy) filtersPrivate() bool {
	return len(p.hosts) == 0 && len(p.cidrs) == 0 && !p.allowPrivate
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

var (
	thisNetPrefix = netip.MustParsePrefix("0.0.0.0/8")
	nat64Prefix   = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
)

// isPrivateAddr classifies non-public addresses: loopback, 0.0.0.0/8,
// link-local (includes 169.254.169.254), RFC1918/ULA, CGNAT and multicast. For
// NAT64 (64:ff9b::/96) and 6to4 (2002::/16) it evaluates the embedded IPv4.
func isPrivateAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is6() {
		b := addr.As16()
		switch {
		case nat64Prefix.Contains(addr):
			return isPrivateAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case sixToFour.Contains(addr):
			return isPrivateAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
		cgnatPrefix.Contains(addr) || thisNetPrefix.Contains(addr)
}

// NewScopeChecker builds the checker. It rejects ambiguous or invalid policies
// (out-of-range port, empty host, invalid CIDR, duplicate project).
func NewScopeChecker(scopes []ProjectScope) (*ScopeChecker, error) {
	return newScopeChecker(scopes, nil)
}

func newScopeChecker(scopes []ProjectScope, resolver Resolver) (*ScopeChecker, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	checker := &ScopeChecker{
		projects: make(map[string]*projectPolicy, len(scopes)),
		resolver: newCachingResolver(resolver, dnsCacheTTL),
	}
	for _, sc := range scopes {
		if strings.TrimSpace(sc.ProjectID) == "" {
			return nil, fmt.Errorf("%w: project scope without project_id", model.ErrInvalidArgument)
		}
		if _, dup := checker.projects[sc.ProjectID]; dup {
			return nil, fmt.Errorf("%w: duplicate project scope %q", model.ErrInvalidArgument, sc.ProjectID)
		}
		policy := &projectPolicy{hosts: make(map[string]map[int]struct{}), allowPrivate: sc.AllowPrivate}
		for _, hp := range sc.AllowedHosts {
			host, _, err := canonicalHost(hp.Host)
			if err != nil {
				return nil, fmt.Errorf("%w: project %s: %v", model.ErrInvalidArgument, sc.ProjectID, err)
			}
			if hp.Port < 1 || hp.Port > 65535 {
				return nil, fmt.Errorf("%w: project %s: host %q port %d out of range", model.ErrInvalidArgument, sc.ProjectID, hp.Host, hp.Port)
			}
			ports := policy.hosts[host]
			if ports == nil {
				ports = make(map[int]struct{})
				policy.hosts[host] = ports
			}
			ports[hp.Port] = struct{}{}
		}
		for _, p := range sc.AllowedCIDRs {
			prefix, err := normalizePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("%w: project %s: %v", model.ErrInvalidArgument, sc.ProjectID, err)
			}
			policy.cidrs = append(policy.cidrs, prefix)
		}
		checker.projects[sc.ProjectID] = policy
	}
	return checker, nil
}

func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, errors.New("invalid CIDR")
	}
	// An IPv4-mapped prefix is interpreted over the embedded IPv4 part only
	// when its length covers the 96 mapping bits: it is canonicalized to
	// IPv4/bits-96 before masking. A shorter prefix is rejected without
	// reinterpreting it as another network.
	if p.Addr().Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped CIDR %s has prefix length %d, want >= 96", p, p.Bits())
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), bits)
	}
	p = p.Masked()
	return p, nil
}

// HostAllowed checks the static part (host+port) without resolving DNS.
// It is used in CONNECT and in the inner request before any dial. It always
// validates host syntax and port range; it only compares against
// allowed_hosts when the project declared that list.
func (s *ScopeChecker) HostAllowed(projectID, host string, port int) error {
	policy, ok := s.projects[projectID]
	if !ok {
		return fmt.Errorf("%w: unknown project %q", ErrScopeDenied, projectID)
	}
	canon, _, err := canonicalHost(host)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScopeDenied, err)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: port %d out of range for host %q", ErrScopeDenied, port, canon)
	}
	if len(policy.hosts) == 0 {
		return nil
	}
	ports, ok := policy.hosts[canon]
	if !ok {
		return fmt.Errorf("%w: host %q is not allowed in project %s", ErrScopeDenied, canon, projectID)
	}
	if _, ok := ports[port]; !ok {
		return fmt.Errorf("%w: port %d is not allowed for host %q in project %s", ErrScopeDenied, port, canon, projectID)
	}
	return nil
}

// ResolveAndAuthorize resolves host and returns the IPs approved by the
// project policy, in resolver order and without duplicates.
//
// Rules:
//   - Lists are opt-in: without allowed_hosts there is no host+port limit;
//     without allowed_cidrs there is no address limit.
//   - With non-empty allowed_cidrs, EVERY destination IP (literal or
//     DNS-resolved) must fall within one of those CIDRs; there are no range
//     exceptions.
//   - IP literal: used as-is (no DNS) and declared filters apply; it never
//     skips explicit CIDRs.
//   - Empty resolver result or error becomes ErrUntrustedDestination.
func (s *ScopeChecker) ResolveAndAuthorize(ctx context.Context, projectID, host string, port int) ([]netip.Addr, error) {
	if err := s.HostAllowed(projectID, host, port); err != nil {
		return nil, err
	}
	canon, isIP, err := canonicalHost(host)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopeDenied, err)
	}
	policy := s.projects[projectID]

	if isIP {
		addr, parseErr := netip.ParseAddr(canon)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrScopeDenied, parseErr)
		}
		addr = addr.Unmap()
		if policy.filtersPrivate() && isPrivateAddr(addr) {
			return nil, fmt.Errorf("%w: %w: %s", ErrUntrustedDestination, ErrPrivateDestination, addr)
		}
		if !policy.allowsAddr(addr) {
			return nil, fmt.Errorf("%w: address %s for %q is outside the project allowed CIDRs", ErrUntrustedDestination, addr, canon)
		}
		return []netip.Addr{addr}, nil
	}

	addrs, err := s.resolver.LookupNetIP(ctx, "ip", canon)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %q: %v", ErrUntrustedDestination, canon, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %q resolved to no addresses", ErrUntrustedDestination, canon)
	}

	approved := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	privateOnly := false
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if policy.filtersPrivate() && isPrivateAddr(addr) {
			privateOnly = true
			continue
		}
		if !policy.allowsAddr(addr) {
			continue
		}
		approved = append(approved, addr)
	}
	if len(approved) == 0 {
		if privateOnly {
			return nil, fmt.Errorf("%w: %w: %q resolves only to private addresses", ErrUntrustedDestination, ErrPrivateDestination, canon)
		}
		return nil, fmt.Errorf("%w: no address for %q matches the project allowed CIDRs", ErrUntrustedDestination, canon)
	}
	return approved, nil
}

// EarlyPrivateCheck rejects a private destination in a filtering project
// before opening capture/tunnel. It is free when it does not apply
// (allow_private or explicit lists): it resolves nothing. A DNS error is NOT
// turned into a rejection: the Dialer decides, remaining the authoritative
// control.
func (s *ScopeChecker) EarlyPrivateCheck(ctx context.Context, projectID, host string) error {
	policy, ok := s.projects[projectID]
	if !ok || !policy.filtersPrivate() {
		return nil
	}
	canon, isIP, err := canonicalHost(host)
	if err != nil {
		return nil
	}
	if isIP {
		if addr, err := netip.ParseAddr(canon); err == nil && isPrivateAddr(addr) {
			return fmt.Errorf("%w: %s", ErrPrivateDestination, addr)
		}
		return nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	addrs, err := s.resolver.LookupNetIP(resolveCtx, "ip", canon)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	for _, addr := range addrs {
		if !isPrivateAddr(addr) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q resolves only to private addresses", ErrPrivateDestination, canon)
}

// allowsAddr applies the project's explicit CIDR filter. Without CIDRs every
// address is allowed; there is no implicit range classification.
func (p *projectPolicy) allowsAddr(addr netip.Addr) bool {
	if len(p.cidrs) == 0 {
		return true
	}
	for _, prefix := range p.cidrs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// canonicalHost normalizes and classifies a host. It returns the canonical
// host, whether it is an IP literal, and an error if it is not a usable host.
func canonicalHost(raw string) (string, bool, error) {
	host := strings.TrimSpace(raw)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", false, errors.New("empty host")
	}
	if strings.ContainsAny(host, "%/\\") {
		// IPv6 zones, paths or separators do not belong in a host.
		return "", false, fmt.Errorf("invalid host %q", raw)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), true, nil
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", false, fmt.Errorf("host too long: %q", raw)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", false, fmt.Errorf("empty label in host %q", raw)
		}
	}
	return host, false, nil
}

// CanonicalAuthority returns "host:port" with the scheme's default port when
// missing. It rejects uncapturable schemes.
func CanonicalAuthority(scheme, host, port string) (string, error) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	defaultPort, ok := schemeDefaultPort[scheme]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
	}
	canon, _, err := canonicalHost(host)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrScopeDenied, err)
	}
	if port == "" {
		return net.JoinHostPort(canon, strconv.Itoa(defaultPort)), nil
	}
	n, err := parsePort(port)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(canon, strconv.Itoa(n)), nil
}

var schemeDefaultPort = map[string]int{
	"http":  80,
	"https": 443,
	"ws":    80,
	"wss":   443,
}

func parsePort(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%w: invalid port %q", ErrScopeDenied, raw)
	}
	return n, nil
}

// SplitAuthority splits "host:port" (IPv6 with brackets included).
func SplitAuthority(authority string) (string, string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		return "", "", fmt.Errorf("%w: invalid authority %q", ErrScopeDenied, authority)
	}
	if _, err := parsePort(port); err != nil {
		return "", "", err
	}
	canon, _, err := canonicalHost(host)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrScopeDenied, err)
	}
	return canon, port, nil
}

// sameAuthority compares two canonical host:port values (host case-insensitive).
func sameAuthority(a, b string) bool {
	ah, ap, aerr := SplitAuthority(a)
	bh, bp, berr := SplitAuthority(b)
	if aerr != nil || berr != nil {
		return false
	}
	return ah == bh && ap == bp
}

// displayAddrs sorts addresses for deterministic messages.
func displayAddrs(addrs []netip.Addr) string {
	strs := make([]string, len(addrs))
	for i, a := range addrs {
		strs[i] = a.String()
	}
	sort.Strings(strs)
	return strings.Join(strs, ",")
}

// resolveTimeout bounds resolution even if the context has no deadline.
const resolveTimeout = 5 * time.Second
