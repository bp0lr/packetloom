package context

import (
	"encoding/json"
	"sort"

	"github.com/packetloom/packetloom/internal/model"
)

// packLimits bounds the views entering the pack. Each limit is halved
// deterministically until the serialized pack fits the byte budget. Aggregate
// metrics (Summary) are never trimmed.
type packLimits struct {
	refs              int
	itemRefs          int
	operations        int
	fields            int
	values            int
	wsTransitions     int
	wsChanges         int
	correlationGroups int
	correlationRefs   int
	correlationOps    int
}

func defaultPackLimits() packLimits {
	return packLimits{
		refs:              100,
		itemRefs:          100,
		operations:        64,
		fields:            64,
		values:            10,
		wsTransitions:     32,
		wsChanges:         64,
		correlationGroups: 32,
		correlationRefs:   20,
		correlationOps:    16,
	}
}

func (limits packLimits) reduce() packLimits {
	reduce := func(value int) int {
		if value <= 1 {
			return 0
		}
		return value / 2
	}
	return packLimits{
		refs:              reduce(limits.refs),
		itemRefs:          reduce(limits.itemRefs),
		operations:        reduce(limits.operations),
		fields:            reduce(limits.fields),
		values:            reduce(limits.values),
		wsTransitions:     reduce(limits.wsTransitions),
		wsChanges:         reduce(limits.wsChanges),
		correlationGroups: reduce(limits.correlationGroups),
		correlationRefs:   reduce(limits.correlationRefs),
		correlationOps:    reduce(limits.correlationOps),
	}
}

func (limits packLimits) zero() bool {
	return limits.refs == 0 && limits.itemRefs == 0 && limits.operations == 0 &&
		limits.fields == 0 && limits.values == 0 && limits.wsTransitions == 0 &&
		limits.wsChanges == 0 && limits.correlationGroups == 0 &&
		limits.correlationRefs == 0 && limits.correlationOps == 0
}

// buildPack assembles the pack within the current limits. It does not decide
// the byte budget: the caller reduces it and calls again.
func buildPack(accumulator *accumulator, snapshot model.ContextSnapshot, source model.Producer, limits packLimits, maxBytes int64) model.ContextPack {
	operations := accumulator.sortedOperations()
	omissions := accumulator.omissions.clone()

	inventoryOperations := operations
	if len(inventoryOperations) > limits.operations {
		omissions.add(model.OmissionKindOperations, model.OmissionReasonBudget, len(inventoryOperations)-limits.operations)
		inventoryOperations = inventoryOperations[:limits.operations]
	}

	pack := model.ContextPack{
		SchemaVersion: model.ContextSchemaVersion,
		Source:        source,
		Snapshot:      snapshot,
		Summary:       accumulator.summary(len(operations)),
		Inventory:     make([]model.ContextInventoryItem, 0, len(inventoryOperations)),
		Operations:    make([]model.ContextOperation, 0, len(inventoryOperations)),
		WebSocket:     accumulator.websocketTransitions(limits, omissions),
		Redaction:     RedactionPolicy(),
		Budget: model.ContextBudget{
			MaxBytes:       maxBytes,
			TokenEstimator: model.TokenEstimatorBytesDiv4V1,
		},
	}

	for _, operation := range inventoryOperations {
		refs := operation.refs
		if len(refs) > limits.itemRefs {
			omissions.add(model.OmissionKindCaptures, model.OmissionReasonBudget, len(refs)-limits.itemRefs)
			refs = refs[:limits.itemRefs]
		}
		refs = sortedCopy(refs)
		pack.Inventory = append(pack.Inventory, model.ContextInventoryItem{
			Operation: operation.operation,
			Host:      operation.host,
			Method:    operation.method,
			Count:     operation.count,
			Statuses:  copyCounts(operation.statuses),
			Refs:      refs,
		})
		pack.Operations = append(pack.Operations, model.ContextOperation{
			Operation:        operation.operation,
			Host:             operation.host,
			Method:           operation.method,
			Count:            operation.count,
			Refs:             append([]string(nil), refs...),
			RequestFields:    operationFieldDistributions(operation, operation.requestFields, limits),
			ResponseFields:   operationFieldDistributions(operation, operation.responseFields, limits),
			ResponseStatuses: copyCounts(operation.statuses),
		})
	}

	pack.Fields = accumulator.fieldDistributions(limits, omissions)
	pack.Correlations = accumulator.correlationSummaries(limits, omissions)
	pack.Refs = accumulator.captureRefs(limits, omissions)
	pack.Omissions = omissions.list()
	pack.Completeness = accumulator.completeness(pack.Omissions)
	pack.Budget.Exhausted = hasBudgetOmission(pack.Omissions)
	return pack
}

func (accumulator *accumulator) summary(operationCount int) model.ContextSummary {
	summary := model.ContextSummary{
		Captures:          len(accumulator.refs),
		Operations:        operationCount,
		Hosts:             sortedCountKeys(accumulator.hosts),
		Methods:           copyCounts(accumulator.methods),
		Statuses:          copyCounts(accumulator.statuses),
		WebSocketMessages: accumulator.wsMessages,
	}
	if !accumulator.firstSeen.IsZero() {
		first := accumulator.firstSeen
		summary.Window.Since = &first
	}
	if !accumulator.lastSeen.IsZero() {
		last := accumulator.lastSeen
		summary.Window.Until = &last
	}
	return summary
}

func (accumulator *accumulator) sortedOperations() []*operationAccumulator {
	result := make([]*operationAccumulator, 0, len(accumulator.operations))
	for _, operation := range accumulator.operations {
		result = append(result, operation)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].count != result[j].count {
			return result[i].count > result[j].count
		}
		if result[i].operation != result[j].operation {
			return result[i].operation < result[j].operation
		}
		if result[i].host != result[j].host {
			return result[i].host < result[j].host
		}
		return result[i].method < result[j].method
	})
	return result
}

func (accumulator *accumulator) fieldDistributions(limits packLimits, omissions *omissionCollector) []model.ContextFieldDistribution {
	fields := accumulator.assembleFields()
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].location != fields[j].location {
			return fields[i].location < fields[j].location
		}
		return fields[i].name < fields[j].name
	})
	if len(fields) > limits.fields {
		omissions.add(model.OmissionKindFields, model.OmissionReasonBudget, len(fields)-limits.fields)
		fields = fields[:limits.fields]
	}
	result := make([]model.ContextFieldDistribution, 0, len(fields))
	for _, field := range fields {
		distribution, omittedValues := fieldDistribution(field, limits.values)
		if omittedValues > 0 {
			omissions.add(model.OmissionKindValues, model.OmissionReasonBudget, omittedValues)
		}
		result = append(result, distribution)
	}
	return result
}

func operationFieldDistributions(operation *operationAccumulator, fields map[string]*fieldAccumulator, limits packLimits) []model.ContextFieldDistribution {
	if len(fields) == 0 {
		return nil
	}
	selected := make([]*fieldAccumulator, 0, len(fields))
	for _, field := range fields {
		selected = append(selected, field)
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].location != selected[j].location {
			return selected[i].location < selected[j].location
		}
		return selected[i].name < selected[j].name
	})
	if len(selected) > limits.fields {
		selected = selected[:limits.fields]
	}
	result := make([]model.ContextFieldDistribution, 0, len(selected))
	for _, field := range selected {
		distribution, _ := fieldDistribution(field, limits.values)
		distribution.Missing = maxInt(0, inspectedCount(operation, field.location)-field.presence)
		result = append(result, distribution)
	}
	return result
}

func fieldDistribution(field *fieldAccumulator, valueLimit int) (model.ContextFieldDistribution, int) {
	totalDistinct := len(field.values) + field.omittedValues
	distribution := model.ContextFieldDistribution{
		Name:     field.name,
		Location: field.location,
		Distinct: totalDistinct,
		Missing:  field.missing,
	}
	if field.redacted {
		// Values of a sensitive field are never stored; Distinct cannot be
		// asserted and the redacted omission is already recorded.
		distribution.Distinct = 0
		distribution.ValuesTruncated = true
		return distribution, 0
	}
	values := make([]model.ContextFieldValue, 0, len(field.values))
	for _, entry := range field.values {
		values = append(values, *entry)
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Count != values[j].Count {
			return values[i].Count > values[j].Count
		}
		return values[i].Value < values[j].Value
	})
	kept := valueLimit
	if kept > len(values) {
		kept = len(values)
	}
	distribution.Values = append([]model.ContextFieldValue(nil), values[:kept]...)
	if kept < len(values) || totalDistinct > kept {
		distribution.ValuesTruncated = true
	}
	omitted := totalDistinct - kept
	if omitted < 0 {
		omitted = 0
	}
	return distribution, omitted
}

func (accumulator *accumulator) websocketTransitions(limits packLimits, omissions *omissionCollector) []model.ContextWebSocketTransition {
	ids := make([]string, 0, len(accumulator.ws))
	for captureID := range accumulator.ws {
		ids = append(ids, captureID)
	}
	sort.Strings(ids)
	if len(ids) > limits.wsTransitions {
		omissions.add(model.OmissionKindWebSocket, model.OmissionReasonBudget, len(ids)-limits.wsTransitions)
		ids = ids[:limits.wsTransitions]
	}
	result := make([]model.ContextWebSocketTransition, 0, len(ids))
	for _, captureID := range ids {
		summary := accumulator.ws[captureID]
		changes := summary.changes
		if len(changes) > limits.wsChanges {
			omissions.add(model.OmissionKindWebSocket, model.OmissionReasonBudget, len(changes)-limits.wsChanges, model.CaptureRef(captureID))
			changes = changes[:limits.wsChanges]
		}
		result = append(result, model.ContextWebSocketTransition{
			CaptureID:  summary.captureID,
			Messages:   summary.messages,
			LongestRun: summary.longestRun,
			Changes:    append([]model.ContextWebSocketChange(nil), changes...),
		})
	}
	return result
}

func (accumulator *accumulator) captureRefs(limits packLimits, omissions *omissionCollector) []string {
	refs := sortedUnique(accumulator.refs)
	if len(refs) > limits.refs {
		omissions.add(model.OmissionKindCaptures, model.OmissionReasonBudget, len(refs)-limits.refs)
		refs = refs[:limits.refs]
	}
	return refs
}

func (accumulator *accumulator) completeness(omissions []model.ContextOmission) model.Completeness {
	if accumulator.unknown {
		return model.CompletenessUnknown
	}
	if accumulator.incomplete {
		return model.CompletenessPartial
	}
	if len(omissions) > 0 {
		return model.CompletenessPartial
	}
	return model.CompletenessComplete
}

func hasBudgetOmission(omissions []model.ContextOmission) bool {
	for _, omission := range omissions {
		if omission.Reason == model.OmissionReasonBudget {
			return true
		}
	}
	return false
}

// stabilizeBudget sets Bytes and EstimatedTokens over the actual serialized
// JSON. Bytes includes its own decimal representation, so it iterates until
// the size is stable (at most 8 passes).
func stabilizeBudget(pack *model.ContextPack) ([]byte, error) {
	var data []byte
	for range 8 {
		encoded, err := json.Marshal(pack)
		if err != nil {
			return nil, err
		}
		data = encoded
		tokens := int64((len(encoded) + 3) / 4)
		if pack.Budget.Bytes == int64(len(encoded)) && pack.Budget.EstimatedTokens == tokens {
			return data, nil
		}
		pack.Budget.Bytes = int64(len(encoded))
		pack.Budget.EstimatedTokens = tokens
	}
	return data, nil
}

func copyCounts(values map[string]int) map[string]int {
	copied := make(map[string]int, len(values))
	for key, count := range values {
		copied[key] = count
	}
	return copied
}

func sortedCountKeys(values map[string]int) []string {
	result := make([]string, 0, len(values))
	for key := range values {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}

func sortedCopy(values []string) []string {
	copied := append([]string(nil), values...)
	sort.Strings(copied)
	return copied
}

func sortedUnique(values []string) []string {
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
