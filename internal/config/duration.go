package config

import (
	"encoding/json"
	"fmt"
	"time"
)

// Duration is a duration serialized as a Go string ("30s", "168h").
// It accepts only valid time.ParseDuration strings; a JSON number is an error.
type Duration time.Duration

// Std returns the native duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// String returns the time.Duration representation.
func (d Duration) String() string { return time.Duration(d).String() }

// UnmarshalJSON requires a duration string.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("config: duration must be a Go duration string (e.g. \"30s\"): %w", err)
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("config: invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalJSON emits a duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}
