package api

import (
	"errors"
	"fmt"

	pctx "github.com/packetloom/packetloom/internal/context"
	"github.com/packetloom/packetloom/internal/model"
)

// redactCapture returns a copy of the capture suitable for REST/MCP metadata.
//
// Redaction is the product's single convention and lives in internal/context:
// RedactCapture redacts the effective URL and the request/response headers
// (cookies, Authorization, tokens, sensitive parameters) without touching
// BodyRef or Identity. Bodies are never included; raw evidence is only served
// through the /body endpoint with raw permission.
func redactCapture(capture model.Capture) model.Capture {
	return pctx.RedactCapture(capture)
}

// redactCapturePage redacts in place a store page (already a copy owned by the
// caller).
func redactCapturePage(page model.CapturePage) model.CapturePage {
	for index := range page.Items {
		page.Items[index] = redactCapture(page.Items[index])
	}
	if page.Items == nil {
		page.Items = []model.Capture{}
	}
	return page
}

// validateContextPack verifies the invariants the API requires before
// returning a pack: schema version, redaction policy, and membership in the
// credential's project. A builder that violates the contract produces an
// internal error, never an unredacted or cross-project pack.
func validateContextPack(pack model.ContextPack, projectID string) error {
	if pack.SchemaVersion != model.ContextSchemaVersion {
		return fmt.Errorf("api: context pack schema_version %d, want %d", pack.SchemaVersion, model.ContextSchemaVersion)
	}
	if pack.Redaction != pctx.RedactionPolicy() {
		return errors.New("api: context pack is not redacted with the default policy")
	}
	if projectID == "" || pack.Snapshot.ProjectID != projectID {
		return errors.New("api: context pack belongs to another project")
	}
	if pack.Budget.TokenEstimator != model.TokenEstimatorBytesDiv4V1 {
		return fmt.Errorf("api: context pack token estimator %q is not declared v1", pack.Budget.TokenEstimator)
	}
	if pack.Budget.MaxBytes <= 0 || pack.Budget.Bytes < 0 || pack.Budget.Bytes > pack.Budget.MaxBytes {
		return fmt.Errorf("api: context pack budget is inconsistent (bytes=%d max=%d)", pack.Budget.Bytes, pack.Budget.MaxBytes)
	}
	if pack.Budget.MaxBytes > model.MaxContextBytes {
		return fmt.Errorf("api: context pack max_bytes %d exceeds contract limit", pack.Budget.MaxBytes)
	}
	switch pack.Completeness {
	case model.CompletenessComplete, model.CompletenessPartial, model.CompletenessUnknown:
	default:
		return fmt.Errorf("api: context pack completeness %q is not declared", pack.Completeness)
	}
	return nil
}
