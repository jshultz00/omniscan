package tracker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
)

type Map struct {
	entries map[string][]string
}

func Load(path string) (*Map, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tracker map: %w", err)
	}
	var raw map[string][]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse tracker map: %w", err)
	}
	return &Map{entries: raw}, nil
}

func (m *Map) Slugs(cweID string) []string {
	if m == nil {
		return nil
	}
	return m.entries[cweID]
}

// Discover POSTs to <trackerBase>/tracker/<slug>/discover for each slug
// mapped to the given CWE. Errors are logged but never returned.
func Discover(client *http.Client, trackerBase, cweID, note string, tm *Map) {
	slugs := tm.Slugs(cweID)
	if len(slugs) == 0 {
		return
	}
	body, _ := json.Marshal(map[string]string{"cwe": cweID, "note": note})
	base := strings.TrimRight(trackerBase, "/")
	for _, slug := range slugs {
		endpoint := fmt.Sprintf("%s/tracker/%s/discover", base, slug)
		resp, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("tracker POST %s: %v", endpoint, err)
			continue
		}
		resp.Body.Close()
		log.Printf("tracker: %s → %d", slug, resp.StatusCode)
	}
}
