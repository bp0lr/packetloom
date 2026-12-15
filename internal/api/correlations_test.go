package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

type fakeContextBuilder struct {
	called int
}

func (f *fakeContextBuilder) BuildContext(context.Context, string, model.ContextRequest) (model.ContextPack, error) {
	f.called++
	return model.ContextPack{
		SchemaVersion: model.ContextSchemaVersion,
		Source:        model.Producer{Name: pctx.SourceName, Version: "test"},
		Snapshot:      model.ContextSnapshot{ProjectID: "p"},
		Completeness:  model.CompletenessComplete,
		Redaction:     pctx.RedactionPolicy(),
		Budget: model.ContextBudget{
			MaxBytes:        1024,
			Bytes:           64,
			EstimatedTokens: 16,
			TokenEstimator:  model.TokenEstimatorBytesDiv4V1,
		},
	}, nil
}

func TestContextCorrelationsRequireRaw(t *testing.T) {
	builder := &fakeContextBuilder{}
	svc := &service{contexts: builder}
	req := model.ContextRequest{Correlations: []model.ContextCorrelationPolicy{{
		Name:      "account",
		Selectors: []model.ContextSelector{{Source: "request", Location: "query", Name: "account"}},
	}}}
	if _, err := svc.buildContext(context.Background(), readOnly, req); !errors.Is(err, model.ErrPermissionDenied) {
		t.Fatalf("err = %v, want permission denied", err)
	}
	if builder.called != 0 {
		t.Fatal("builder called for non-raw principal")
	}
	if _, err := svc.buildContext(context.Background(), readRaw, req); err != nil {
		t.Fatalf("raw principal: %v", err)
	}
	if builder.called != 1 {
		t.Fatalf("builder called %d times, want 1", builder.called)
	}

	server := newAgentTestServer(&fakeAgent{})
	server.service = svc
	body := `{"correlations":[{"name":"account","selectors":[{"source":"request","location":"query","name":"account"}]}]}`
	rec := httptest.NewRecorder()
	request := requestAs(readOnly, http.MethodPost, "/v1/context", body)
	request.Header.Set("Content-Type", "application/json")
	server.handleContext(rec, request)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
	if builder.called != 1 {
		t.Fatal("builder called by forbidden POST")
	}
	rec = httptest.NewRecorder()
	request = requestAs(readRaw, http.MethodPost, "/v1/context", body)
	request.Header.Set("Content-Type", "application/json")
	server.handleContext(rec, request)
	if rec.Code != http.StatusOK {
		t.Fatalf("raw POST status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"schema_version":2`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}
