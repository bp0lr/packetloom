package store

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/packetloom/packetloom/internal/model"
)

// listCapturesAt resolves a page of captures frozen at the watermark.
//
// Branch A (almost all): rows in `captures` whose commit_seq <= watermark. Since
// a capture's commit_seq is always the version_seq of its latest version,
// those rows are already exactly the version current at the watermark, without touching
// capture_versions.
//
// Branch B (rare): captures that changed after the watermark (commit_seq >
// watermark, typically in flight): resolved from capture_versions with the
// last version <= watermark.
//
// Both branches apply the same filters, are merged by seq DESC, and cut
// at limit+1 to know if there is a next page.
func (s *Store) listCapturesAt(ctx context.Context, q queryer, projectID string, cq model.CaptureQuery, watermark, beforeSeq int64, limit int) ([]model.Capture, bool, error) {
	// Branch A.
	whereA, argsA := captureFilterSQL("c", "c.id", cq)
	queryA := `SELECT ` + prefixedLatestColumns("c") + ` FROM captures c
		WHERE c.project_id = ? AND c.commit_seq <= ?` + whereA
	args := append([]any{projectID, watermark}, argsA...)
	if beforeSeq > 0 {
		queryA += " AND c.seq < ?"
		args = append(args, beforeSeq)
	}
	queryA += " ORDER BY c.seq DESC LIMIT ?"
	args = append(args, limit+1)

	rows, err := q.QueryContext(ctx, queryA, args...)
	if err != nil {
		return nil, false, fmt.Errorf("store: list captures: %w", err)
	}
	var items []model.Capture
	var ids []string
	for rows.Next() {
		r, err := scanLatestCapture(rows)
		if err != nil {
			rows.Close()
			return nil, false, fmt.Errorf("store: list captures: %w", err)
		}
		c, err := captureFromRow(r, nil, nil)
		if err != nil {
			rows.Close()
			return nil, false, err
		}
		items = append(items, c)
		ids = append(ids, c.ID)
	}
	if err := rows.Close(); err != nil {
		return nil, false, fmt.Errorf("store: list captures: %w", err)
	}
	if err := attachHeaders(ctx, q, items, ids); err != nil {
		return nil, false, err
	}

	// Branch B: only captures modified after the watermark. The "+" in
	// project_id forces the planner to use captures_commit (small range) instead
	// of scanning all project captures.
	whereB, argsB := captureFilterSQL("cv", "cv.capture_id", cq)
	queryB := `SELECT ` + captureVersionColumns + ` FROM capture_versions cv
		WHERE cv.capture_id IN (SELECT id FROM captures WHERE +project_id = ? AND commit_seq > ?)
		  AND cv.version_seq = (SELECT MAX(v.version_seq) FROM capture_versions v
		                        WHERE v.capture_id = cv.capture_id AND v.version_seq <= ?)` + whereB
	argsQB := append([]any{projectID, watermark, watermark}, argsB...)
	if beforeSeq > 0 {
		queryB += " AND cv.seq < ?"
		argsQB = append(argsQB, beforeSeq)
	}
	queryB += " ORDER BY cv.seq DESC LIMIT ?"
	argsQB = append(argsQB, limit+1)
	rowsB, err := q.QueryContext(ctx, queryB, argsQB...)
	if err != nil {
		return nil, false, fmt.Errorf("store: list in-flight captures: %w", err)
	}
	for rowsB.Next() {
		c, err := scanCaptureVersion(rowsB)
		if err != nil {
			rowsB.Close()
			return nil, false, err
		}
		items = append(items, c)
	}
	if err := rowsB.Close(); err != nil {
		return nil, false, fmt.Errorf("store: list in-flight captures: %w", err)
	}

	sort.SliceStable(items, func(i, j int) bool { return items[i].Sequence > items[j].Sequence })
	extra := false
	if len(items) > limit {
		items = items[:limit]
		extra = true
	}
	if items == nil {
		items = make([]model.Capture, 0)
	}
	return items, extra, nil
}

// captureFilterSQL translates CaptureQuery to " AND ..." conditions over the
// given alias (captures or capture_versions share column names except
// id, which arrives in idCol).
func captureFilterSQL(alias, idCol string, q model.CaptureQuery) (string, []any) {
	var b strings.Builder
	var args []any
	col := func(name string) string { return alias + "." + name }
	add := func(cond string, a ...any) {
		b.WriteString(" AND ")
		b.WriteString(cond)
		args = append(args, a...)
	}
	if id := strings.TrimSpace(q.CaptureID); id != "" {
		add(idCol+" = ?", id)
	}
	if h := strings.TrimSpace(q.Host); h != "" {
		add(col("host")+" = ?", strings.ToLower(h))
	}
	if q.Method != "" {
		add(col("request_method")+" = ?", q.Method)
	}
	if q.Status != 0 {
		add(col("response_status")+" = ?", q.Status)
	}
	if q.AgentID != "" {
		add(col("agent_id")+" = ?", q.AgentID)
	}
	if q.Since != nil {
		add(col("started_at")+" >= ?", q.Since.UTC().UnixNano())
	}
	if q.Until != nil {
		add(col("started_at")+" < ?", q.Until.UTC().UnixNano())
	}
	if q.Session != "" {
		add(col("session")+" = ?", q.Session)
	}
	if q.ReplayOf != "" {
		add(col("replay_of")+" = ?", q.ReplayOf)
	}
	if p := q.PathPrefix; p != "" {
		// Path = from the first '/' after "scheme://".
		add("substr("+col("request_url")+", instr(substr("+col("request_url")+", 9), '/') + 8) LIKE ? ESCAPE '\\'",
			likeEscape(p)+"%")
	}
	if u := q.URLContains; u != "" {
		add(col("request_url")+" LIKE ? ESCAPE '\\'", "%"+likeEscape(u)+"%")
	}
	if hs := strings.Trim(strings.ToLower(strings.TrimSpace(q.HostSuffix)), "."); hs != "" {
		add("("+col("host")+" = ? OR "+col("host")+" LIKE ? ESCAPE '\\')", hs, "%."+likeEscape(hs))
	}
	if q.StatusClass >= 1 && q.StatusClass <= 5 {
		add(col("response_status")+" BETWEEN ? AND ?", q.StatusClass*100, q.StatusClass*100+99)
	}
	// capture_headers stores CURRENT headers. A capture_versions
	// row (superseded state) carries its own as JSON: filtering it
	// against capture_headers would return the old version due to headers that
	// only appeared after the watermark (e.g. response headers).
	versioned := alias == "cv"
	if ct := strings.TrimSpace(q.ContentType); ct != "" {
		pattern := strings.ToLower(likeEscape(ct)) + "%"
		if versioned {
			add(`EXISTS (SELECT 1 FROM json_each(`+col("response_headers")+`) j
				WHERE lower(json_extract(j.value, '$.name')) = 'content-type'
				  AND lower(json_extract(j.value, '$.value')) LIKE ? ESCAPE '\')`, pattern)
		} else {
			add(`EXISTS (SELECT 1 FROM capture_headers h WHERE h.capture_id = `+idCol+`
				AND h.side = 'response' AND lower(h.name) = 'content-type' AND lower(h.value) LIKE ? ESCAPE '\')`,
				pattern)
		}
	}
	if hd := strings.TrimSpace(q.Header); hd != "" {
		name, value, hasValue := strings.Cut(hd, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		valuePattern := "%" + strings.ToLower(likeEscape(strings.TrimSpace(value))) + "%"
		switch {
		case versioned:
			src := `(SELECT j.value AS hv FROM json_each(` + col("request_headers") + `) j
				UNION ALL SELECT j.value FROM json_each(` + col("response_headers") + `) j)`
			if hasValue {
				add(`EXISTS (SELECT 1 FROM `+src+` WHERE lower(json_extract(hv, '$.name')) = ?
					AND lower(json_extract(hv, '$.value')) LIKE ? ESCAPE '\')`, name, valuePattern)
			} else {
				add(`EXISTS (SELECT 1 FROM `+src+` WHERE lower(json_extract(hv, '$.name')) = ?)`, name)
			}
		case hasValue:
			add(`EXISTS (SELECT 1 FROM capture_headers h WHERE h.capture_id = `+idCol+`
				AND lower(h.name) = ? AND lower(h.value) LIKE ? ESCAPE '\')`, name, valuePattern)
		default:
			add(`EXISTS (SELECT 1 FROM capture_headers h WHERE h.capture_id = `+idCol+` AND lower(h.name) = ?)`, name)
		}
	}
	return b.String(), args
}

func likeEscape(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(v)
}

// attachHeaders bulk-loads the headers for the captures on the page.
func attachHeaders(ctx context.Context, q queryer, items []model.Capture, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := q.QueryContext(ctx, `SELECT capture_id, side, name, value FROM capture_headers
		WHERE capture_id IN (`+placeholders+`) ORDER BY capture_id, side, ordinal`, args...)
	if err != nil {
		return fmt.Errorf("store: read page headers: %w", err)
	}
	defer rows.Close()
	type key struct {
		id   string
		side model.BodySide
	}
	byKey := map[key][]model.Header{}
	for rows.Next() {
		var id, side, name, value string
		if err := rows.Scan(&id, &side, &name, &value); err != nil {
			return fmt.Errorf("store: read page headers: %w", err)
		}
		k := key{id, model.BodySide(side)}
		byKey[k] = append(byKey[k], model.Header{Name: name, Value: value})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: read page headers: %w", err)
	}
	for i := range items {
		items[i].Request.Headers = nonNilHeaders(byKey[key{items[i].ID, model.BodySideRequest}])
		if items[i].Response != nil {
			items[i].Response.Headers = nonNilHeaders(byKey[key{items[i].ID, model.BodySideResponse}])
		}
	}
	return nil
}
