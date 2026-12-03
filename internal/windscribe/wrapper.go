package windscribe

import (
	"encoding/json"

	"transmission-windscribe/internal/nofollow"
)

// Choice is /windscribe/wrapper.json. Port 0 means the connect argv omits the port.
type Choice struct {
	Static   bool   `json:"static"`
	Location string `json:"location"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// LoadChoice reads a choice file. Invalid JSON returns an error.
func LoadChoice(path string) (Choice, error) {
	b, err := nofollow.ReadFile(path)
	if err != nil {
		return Choice{}, err
	}
	var c Choice
	if err := json.Unmarshal(b, &c); err != nil {
		return Choice{}, err
	}
	return c, nil
}

// SaveChoice writes path by creating a temp file in the same directory, mode 0600, then renaming.
func SaveChoice(path string, c Choice, uid, gid int) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return nofollow.WriteFile(path, b, 0o600, uid, gid)
}
