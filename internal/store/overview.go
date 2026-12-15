package store

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// Aggregate views for agents: the site map per host and sessions. They are
// read queries without snapshot/cursor: a bounded summary of the current state.

const (
	maxHostRows = 500
	maxTopPaths = 15
)

// Hosts builds the project site map: per host, captures, status, methods,
// sessions, and most frequent paths.
func (s *Store) Hosts(ctx context.Context, projectID string, filter model.HostFilter) ([]model.HostSummary, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, err
	}
	where := " WHERE c.project_id = ? AND c.host IS NOT NULL AND c.host != ''"
	args := []any{projectID}
	if filter.Session != "" {
		where += " AND c.session = ?"
		args = append(args, filter.Session)
	}
	if hs := strings.Trim(strings.ToLower(strings.TrimSpace(filter.HostSuffix)), "."); hs != "" {
		where += " AND (c.host = ? OR c.host LIKE ? ESCAPE '\\')"
		args = append(args, hs, "%."+likeEscape(hs))
	}

	rows, err := s.rdb.QueryContext(ctx, `SELECT c.host, COUNT(*), MIN(c.started_at), MAX(c.started_at)
		FROM captures c`+where+` GROUP BY c.host ORDER BY COUNT(*) DESC LIMIT ?`, append(args, maxHostRows)...)
	if err != nil {
		return nil, fmt.Errorf("store: hosts: %w", err)
	}
	byHost := map[string]*model.HostSummary{}
	var order []string
	for rows.Next() {
		h := &model.HostSummary{StatusClass: map[string]int64{}, Methods: map[string]int64{}, Sessions: []string{}, Technologies: []string{}, TopPaths: []model.PathCount{}}
		var first, last int64
		if err := rows.Scan(&h.Host, &h.Captures, &first, &last); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: hosts: %w", err)
		}
		h.FirstSeen = time.Unix(0, first).UTC()
		h.LastSeen = time.Unix(0, last).UTC()
		byHost[h.Host] = h
		order = append(order, h.Host)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: hosts: %w", err)
	}
	if len(order) == 0 {
		return []model.HostSummary{}, nil
	}

	// Distributions (one pass per dimension, grouped in SQL).
	type agg struct {
		query string
		apply func(h *model.HostSummary, key string, n int64)
	}
	aggs := []agg{
		{`SELECT c.host, COALESCE(CAST(c.response_status / 100 AS TEXT) || 'xx', 'none'), COUNT(*) FROM captures c` + where + ` GROUP BY 1, 2`,
			func(h *model.HostSummary, k string, n int64) { h.StatusClass[k] = n }},
		{`SELECT c.host, c.request_method, COUNT(*) FROM captures c` + where + ` GROUP BY 1, 2`,
			func(h *model.HostSummary, k string, n int64) { h.Methods[k] = n }},
		{`SELECT c.host, c.session, COUNT(*) FROM captures c` + where + ` AND c.session != '' GROUP BY 1, 2`,
			func(h *model.HostSummary, k string, _ int64) { h.Sessions = append(h.Sessions, k) }},
	}
	for _, a := range aggs {
		rows, err := s.rdb.QueryContext(ctx, a.query, args...)
		if err != nil {
			return nil, fmt.Errorf("store: hosts: %w", err)
		}
		for rows.Next() {
			var host, key string
			var n int64
			if err := rows.Scan(&host, &key, &n); err != nil {
				rows.Close()
				return nil, fmt.Errorf("store: hosts: %w", err)
			}
			if h := byHost[host]; h != nil {
				a.apply(h, key, n)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("store: hosts: %w", err)
		}
	}

	// Most frequent paths per host (path without query), computed in Go over
	// distinct URLs: bounded by the number of returned hosts.
	pathRows, err := s.rdb.QueryContext(ctx, `SELECT c.host, c.request_url, COUNT(*) FROM captures c`+where+` GROUP BY 1, 2`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: hosts paths: %w", err)
	}
	paths := map[string]map[string]int64{}
	for pathRows.Next() {
		var host, raw string
		var n int64
		if err := pathRows.Scan(&host, &raw, &n); err != nil {
			pathRows.Close()
			return nil, fmt.Errorf("store: hosts paths: %w", err)
		}
		if byHost[host] == nil {
			continue
		}
		p := raw
		if u, err := url.Parse(raw); err == nil {
			p = u.EscapedPath()
			if p == "" {
				p = "/"
			}
		}
		if paths[host] == nil {
			paths[host] = map[string]int64{}
		}
		paths[host][p] += n
	}
	pathRows.Close()
	if err := pathRows.Err(); err != nil {
		return nil, fmt.Errorf("store: hosts paths: %w", err)
	}
	for host, counts := range paths {
		list := make([]model.PathCount, 0, len(counts))
		for p, n := range counts {
			list = append(list, model.PathCount{Path: p, Count: n})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Path < list[j].Path
		})
		if len(list) > maxTopPaths {
			list = list[:maxTopPaths]
		}
		byHost[host].TopPaths = list
	}

	out := make([]model.HostSummary, 0, len(order))
	for _, h := range order {
		sort.Strings(byHost[h].Sessions)
		sort.Strings(byHost[h].Technologies)
		out = append(out, *byHost[h])
	}
	return out, nil
}

// maxSessionRows bounds the session listing (newest first).
const maxSessionRows = 500

// Sessions lists the project's sessions with counts, newest to oldest.
// Retention bounds the volume: it is a GROUP BY over the
// captures_project_session index.
func (s *Store) Sessions(ctx context.Context, projectID string) ([]model.SessionSummary, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if err := validateProjectID(projectID); err != nil {
		return nil, err
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT c.session, COUNT(*), COUNT(DISTINCT c.host),
			SUM(CASE WHEN c.response_status >= 400 OR c.error_kind IS NOT NULL THEN 1 ELSE 0 END),
			SUM(CASE WHEN c.replay_of != '' THEN 1 ELSE 0 END),
			MIN(c.started_at), MAX(c.started_at)
		FROM captures c WHERE c.project_id = ?
		GROUP BY c.session ORDER BY MAX(c.started_at) DESC LIMIT ?`, projectID, maxSessionRows)
	if err != nil {
		return nil, fmt.Errorf("store: sessions: %w", err)
	}
	defer rows.Close()
	out := []model.SessionSummary{}
	for rows.Next() {
		var row model.SessionSummary
		var first, last int64
		if err := rows.Scan(&row.Session, &row.Captures, &row.Hosts, &row.Errors, &row.Replays, &first, &last); err != nil {
			return nil, fmt.Errorf("store: sessions: %w", err)
		}
		row.FirstSeen = time.Unix(0, first).UTC()
		row.LastSeen = time.Unix(0, last).UTC()
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: sessions: %w", err)
	}
	return out, nil
}
