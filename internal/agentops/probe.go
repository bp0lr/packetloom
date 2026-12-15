package agentops

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/packetloom/packetloom/internal/bodytext"
	"github.com/packetloom/packetloom/internal/model"
)

// Minimal response-comparison templates for access control.
// Each variant is a normal replay (captured, with replay_of). Flags are
// heuristics for the agent to decide what to review; they are not confirmed
// findings. For arbitrary values the agent uses replay with mutations.

type variant struct {
	name  string
	mut   model.ReplayMutations
	value string
}

var authHeaders = []string{"Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "Api-Key"}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func buildVariants(template string, orig model.Capture, body []byte, only []string) ([]variant, error) {
	return buildVariantsFor(template, orig, body, only, "")
}

func buildVariantsFor(template string, orig model.Capture, body []byte, only []string, operationID string) ([]variant, error) {
	switch template {
	case "auth_strip":
		return authStripVariants(orig), nil
	case "method_swap":
		return methodSwapVariants(orig), nil
	case "id_swap":
		return idSwapVariantsFor(orig, body, only, operationID), nil
	default:
		return nil, fmt.Errorf("%w: template must be auth_strip, method_swap or id_swap", model.ErrInvalidArgument)
	}
}

func authStripVariants(orig model.Capture) []variant {
	present := []string{}
	for _, name := range authHeaders {
		for _, h := range orig.Request.Headers {
			if strings.EqualFold(h.Name, name) {
				present = append(present, name)
				break
			}
		}
	}
	out := []variant{{name: "no_auth", mut: model.ReplayMutations{HeadersDel: authHeaders}}}
	if len(present) > 1 {
		for _, name := range present {
			out = append(out, variant{name: "without_" + strings.ToLower(name), mut: model.ReplayMutations{HeadersDel: []string{name}}})
		}
	}
	return out
}

func methodSwapVariants(orig model.Capture) []variant {
	out := []variant{}
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"} {
		if strings.EqualFold(m, orig.Request.Method) {
			continue
		}
		out = append(out, variant{name: "method_" + strings.ToLower(m), mut: model.ReplayMutations{Method: m}})
	}
	return out
}

func idSwapVariants(orig model.Capture, body []byte, only []string) []variant {
	return idSwapVariantsFor(orig, body, only, "")
}

func idSwapVariantsFor(orig model.Capture, body []byte, only []string, operationID string) []variant {
	u, err := url.Parse(orig.Request.URL)
	if err != nil {
		return nil
	}
	out := []variant{}
	segments := strings.Split(u.EscapedPath(), "/")
	for i, seg := range segments {
		if len(out) >= maxProbeVariants {
			break
		}
		for altIndex, alt := range idAlternativesFor(seg, fmt.Sprintf("%s\x00path\x00%d\x00%s", operationID, i, seg)) {
			if len(out) >= maxProbeVariants {
				break
			}
			cp := append([]string(nil), segments...)
			cp[i] = alt
			out = append(out, variant{name: fmt.Sprintf("path[%d]#%d", i, altIndex), value: alt, mut: model.ReplayMutations{Path: strings.Join(cp, "/")}})
		}
	}
	q := u.Query()
	for _, k := range sortedQueryKeys(q) {
		if !wanted(only, k) {
			continue
		}
		val := q.Get(k)
		if len(out) >= maxProbeVariants {
			break
		}
		for altIndex, alt := range idAlternativesFor(val, fmt.Sprintf("%s\x00query\x00%s\x00%s", operationID, k, val)) {
			if len(out) >= maxProbeVariants {
				break
			}
			out = append(out, variant{name: fmt.Sprintf("query.%s#%d", k, altIndex), value: alt, mut: model.ReplayMutations{QuerySet: map[string]string{k: alt}}})
		}
	}
	for _, f := range jsonScalars(requestJSONText(orig, body)) {
		if !wanted(only, f.path) || !strings.Contains(strings.ToLower(f.path), "id") {
			continue
		}
		if len(out) >= maxProbeVariants {
			break
		}
		for altIndex, alt := range idAlternativesFor(f.value, fmt.Sprintf("%s\x00json\x00%s\x00%s", operationID, f.path, f.value)) {
			if len(out) >= maxProbeVariants {
				break
			}
			var v any = alt
			if n, err := strconv.ParseInt(alt, 10, 64); err == nil && f.number {
				v = n
			}
			out = append(out, variant{name: fmt.Sprintf("json.%s#%d", f.path, altIndex), value: alt, mut: model.ReplayMutations{JSONSet: map[string]any{f.path: v}}})
		}
	}
	return out
}

func idAlternatives(v string) []string {
	return idAlternativesFor(v, v)
}

func idAlternativesFor(v, seed string) []string {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && v != "" {
		return dedupeExcept([]string{strconv.FormatInt(n+1, 10), strconv.FormatInt(n-1, 10), "1"}, v)
	}
	if uuidRe.MatchString(v) {
		return []string{deterministicUUID(seed)}
	}
	return nil
}

// deterministicUUID derives a stable UUID v4 from a seed (operation_id + field
// + value), without randomUUID: a retry identifies the same mutation.
func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("packetloom-uuid\x00" + seed))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

type jsonField struct {
	path   string
	value  string
	number bool
}

// requestJSONText returns the original request body decoded according to its
// Content-Encoding (bounded), to enumerate JSON fields.
func requestJSONText(orig model.Capture, body []byte) []byte {
	enc := headerValue(orig.Request.Headers, "Content-Encoding")
	if identityEncoding(enc) || len(body) == 0 {
		return body
	}
	decoded, ok := bodytext.Decode(bytes.NewReader(body), enc, maxDecodedRequestBytes+1)
	if !ok || int64(len(decoded)) > maxDecodedRequestBytes {
		return nil
	}
	return decoded
}

// jsonScalars lists scalar leaves (string/number) of a JSON body, up to
// depth 4. Paths use the same dot notation as json_set:
// keys containing "." or empty keys are omitted (json_set could not address them).
func jsonScalars(body []byte) []jsonField {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // numbers > 2^53 keep their exact digits
	if err := dec.Decode(&doc); err != nil {
		return nil
	}
	var out []jsonField
	var walk func(node any, prefix string, depth int)
	walk = func(node any, prefix string, depth int) {
		if depth > 4 || len(out) >= 64 {
			return
		}
		switch n := node.(type) {
		case map[string]any:
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if k == "" || strings.Contains(k, ".") {
					continue
				}
				walk(n[k], joinPath(prefix, k), depth+1)
			}
		case []any:
			if len(n) > 0 {
				walk(n[0], joinPath(prefix, "0"), depth+1)
			}
		case string:
			if prefix != "" {
				out = append(out, jsonField{path: prefix, value: n})
			}
		case json.Number:
			if prefix != "" {
				out = append(out, jsonField{path: prefix, value: n.String(), number: true})
			}
		}
	}
	walk(doc, "", 0)
	return out
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func flagsFor(template string, v variant, res model.ReplayResult, orig model.Capture) []string {
	if res.Error != "" {
		return nil
	}
	origStatus := 0
	if orig.Response != nil {
		origStatus = orig.Response.Status
	}
	var flags []string
	if res.Status != origStatus {
		flags = append(flags, "status_changed")
	}
	ok := res.Status >= 200 && res.Status < 300
	origOK := origStatus >= 200 && origStatus < 300
	sim := 0.0
	if res.Diff != nil {
		sim = res.Diff.Similarity
	}
	switch template {
	case "auth_strip":
		if ok && origOK && sim >= 0.9 {
			flags = append(flags, "auth_not_enforced_candidate")
		}
	case "id_swap":
		if ok && origOK && sim < 0.95 && res.BodyBytes > 0 {
			flags = append(flags, "object_access_candidate")
		}
	case "method_swap":
		if ok && v.mut.Method != "OPTIONS" && v.mut.Method != "HEAD" {
			flags = append(flags, "method_accepted")
		}
	}
	return flags
}

func summarize(r model.ProbeResult) string {
	flagged, errs := 0, 0
	counts := map[string]int{}
	for _, v := range r.Variants {
		if v.Error != "" {
			errs++
		}
		if len(v.Flags) > 0 {
			flagged++
		}
		for _, f := range v.Flags {
			counts[f]++
		}
	}
	parts := make([]string, 0, len(counts))
	for f, n := range counts {
		parts = append(parts, fmt.Sprintf("%s=%d", f, n))
	}
	sort.Strings(parts)
	s := fmt.Sprintf("%d variants, %d flagged, %d errors", len(r.Variants), flagged, errs)
	if len(parts) > 0 {
		s += " (" + strings.Join(parts, ", ") + ")"
	}
	return s + ". Flags are heuristics: verify manually."
}

func wanted(only []string, name string) bool {
	if len(only) == 0 {
		return true
	}
	for _, o := range only {
		if o == name {
			return true
		}
	}
	return false
}

func sortedQueryKeys(q url.Values) []string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func dedupeExcept(list []string, except string) []string {
	seen := map[string]bool{except: true}
	out := []string{}
	for _, v := range list {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func sortStrings(lists ...[]string) {
	for _, l := range lists {
		sort.Strings(l)
	}
}
