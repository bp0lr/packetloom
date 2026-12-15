package context

import "github.com/packetloom/packetloom/internal/model"

// RedactHeaders returns a redacted copy of a model header slice. Order,
// duplicate names and duplicate (name, value) pairs stay in observed order.
// The input slice and its entries are never modified.
func RedactHeaders(headers []model.Header) []model.Header {
	if headers == nil {
		return nil
	}
	redacted := make([]model.Header, len(headers))
	for index, header := range headers {
		redacted[index] = model.Header{Name: header.Name, Value: RedactHeaderValue(header.Name, header.Value)}
	}
	return redacted
}
