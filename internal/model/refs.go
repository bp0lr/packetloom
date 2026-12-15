package model

import "strconv"

// Canonical prefix for evidence references (handoff and Context Packs).
const RefPrefix = "packetloom:capture/"

// CaptureRef returns "packetloom:capture/<id>".
func CaptureRef(captureID string) string {
	return RefPrefix + captureID
}

// RequestRef returns "packetloom:capture/<id>/request".
func RequestRef(captureID string) string {
	return RefPrefix + captureID + "/request"
}

// ResponseRef returns "packetloom:capture/<id>/response".
func ResponseRef(captureID string) string {
	return RefPrefix + captureID + "/response"
}

// WebSocketRef returns "packetloom:capture/<id>/ws/<sequence>".
func WebSocketRef(captureID string, sequence int64) string {
	return RefPrefix + captureID + "/ws/" + strconv.FormatInt(sequence, 10)
}
