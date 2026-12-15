# Authorized Use Notice

Packetloom is a network traffic capture, storage and replay service. It can intercept HTTP(S) and WebSocket traffic, expose captured credentials and data to authorized credentials, and (when the `active` feature is enabled) replay captured requests or run minimal access-control probes.

You must:

- use Packetloom only on systems, networks, accounts and data that you own or have explicit written authorization to test;
- comply with applicable laws, contracts and rules of engagement;
- protect the owner key, agent tokens, proxy CA private key, captured corpus, backups and (only when the `context` feature is enabled) `correlation.hmac.key`;
- keep the service inaccessible to unauthorized clients. The default bare profile is intentionally unauthenticated (open proxy/API, redaction off, destination scope allow-all including private targets, policy limits off) and its Docker Compose ports are published on all host interfaces: restrict exposure with a firewall/security group, or enable `auth`, `tls`, `scope`, `redaction`, `limits` and `network_guard` when listening beyond a trusted local network.

You must not use Packetloom to access, intercept, store or replay traffic without authorization, or to attack third parties. The authors provide this software without warranty and are not responsible for misuse.
