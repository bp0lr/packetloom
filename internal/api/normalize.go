package api

import "github.com/packetloom/packetloom/internal/model"

// The v1 protocol serializes arrays as [] and never as null. The store should
// comply, but api normalizes the copies it returns so a partial response does
// not change shape.

func ensureHeaderSlice(headers []model.Header) []model.Header {
	if headers == nil {
		return []model.Header{}
	}
	return headers
}

func normalizeCapture(capture model.Capture) model.Capture {
	capture.Request.Headers = ensureHeaderSlice(capture.Request.Headers)
	if capture.Response != nil {
		response := *capture.Response
		response.Headers = ensureHeaderSlice(capture.Response.Headers)
		capture.Response = &response
	}
	return capture
}

func normalizeCapturePage(page model.CapturePage) model.CapturePage {
	if page.Items == nil {
		page.Items = []model.Capture{}
	}
	return page
}

func normalizeWebSocketPage(page model.WebSocketPage) model.WebSocketPage {
	if page.Items == nil {
		page.Items = []model.WebSocketMessage{}
	}
	return page
}

// normalizeContextPack ensures non-nil arrays and maps in all sections.
func normalizeContextPack(pack model.ContextPack) model.ContextPack {
	if pack.Refs == nil {
		pack.Refs = []string{}
	}
	if pack.Summary.Hosts == nil {
		pack.Summary.Hosts = []string{}
	}
	if pack.Summary.Methods == nil {
		pack.Summary.Methods = map[string]int{}
	}
	if pack.Summary.Statuses == nil {
		pack.Summary.Statuses = map[string]int{}
	}
	if pack.Inventory == nil {
		pack.Inventory = []model.ContextInventoryItem{}
	}
	for index := range pack.Inventory {
		if pack.Inventory[index].Refs == nil {
			pack.Inventory[index].Refs = []string{}
		}
		if pack.Inventory[index].Statuses == nil {
			pack.Inventory[index].Statuses = map[string]int{}
		}
	}
	if pack.Operations == nil {
		pack.Operations = []model.ContextOperation{}
	}
	for index := range pack.Operations {
		if pack.Operations[index].Refs == nil {
			pack.Operations[index].Refs = []string{}
		}
		if pack.Operations[index].RequestFields == nil {
			pack.Operations[index].RequestFields = []model.ContextFieldDistribution{}
		}
		if pack.Operations[index].ResponseFields == nil {
			pack.Operations[index].ResponseFields = []model.ContextFieldDistribution{}
		}
		if pack.Operations[index].ResponseStatuses == nil {
			pack.Operations[index].ResponseStatuses = map[string]int{}
		}
	}
	if pack.Fields == nil {
		pack.Fields = []model.ContextFieldDistribution{}
	}
	for index := range pack.Fields {
		if pack.Fields[index].Values == nil {
			pack.Fields[index].Values = []model.ContextFieldValue{}
		}
	}
	if pack.WebSocket == nil {
		pack.WebSocket = []model.ContextWebSocketTransition{}
	}
	for index := range pack.WebSocket {
		if pack.WebSocket[index].Changes == nil {
			pack.WebSocket[index].Changes = []model.ContextWebSocketChange{}
		}
	}
	if pack.Correlations == nil {
		pack.Correlations = []model.ContextCorrelationSummary{}
	}
	for index := range pack.Correlations {
		if pack.Correlations[index].Groups == nil {
			pack.Correlations[index].Groups = []model.ContextCorrelationGroup{}
		}
		for groupIndex := range pack.Correlations[index].Groups {
			group := &pack.Correlations[index].Groups[groupIndex]
			if group.Refs == nil {
				group.Refs = []string{}
			}
			if group.Operations == nil {
				group.Operations = map[string]int{}
			}
		}
	}
	if pack.Omissions == nil {
		pack.Omissions = []model.ContextOmission{}
	}
	for index := range pack.Omissions {
		if pack.Omissions[index].Refs == nil {
			pack.Omissions[index].Refs = []string{}
		}
	}
	return pack
}
