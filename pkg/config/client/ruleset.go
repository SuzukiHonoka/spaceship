package client

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SuzukiHonoka/spaceship/v2/internal/router"
)

// RuleSet is a reusable list of match entries. Format is "text" or "bundle".
type RuleSet struct {
	Format                string `json:"format,omitempty"`
	Type                  string `json:"type,omitempty"`
	Path                  string `json:"path,omitempty"`
	URL                   string `json:"url,omitempty"`
	DownloadOutbound      string `json:"download_outbound,omitempty"`
	SHA256                string `json:"sha256,omitempty"`
	UpdateIntervalSeconds int    `json:"update_interval_seconds,omitempty"`
	CachePath             string `json:"cache_path,omitempty"`
	MaxBytes              int64  `json:"max_bytes,omitempty"`
}

// NormalizeRuleSets checks names and bounds and returns router specs.
// Download and parsing happen in the router so a bad file does not change
// process policy until the load succeeds.
func NormalizeRuleSets(in map[string]*RuleSet) ([]router.RuleSetSpec, error) {
	if len(in) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(in))
	for name := range in {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]router.RuleSetSpec, 0, len(names))
	for _, name := range names {
		spec := in[name]
		if spec == nil {
			return nil, fmt.Errorf("rule set %q is empty", name)
		}
		format := strings.ToLower(strings.TrimSpace(spec.Format))
		if format == "" {
			format = "text"
		}
		interval := time.Duration(spec.UpdateIntervalSeconds) * time.Second
		out = append(out, router.RuleSetSpec{
			Name:             name,
			Format:           format,
			Type:             strings.ToLower(strings.TrimSpace(spec.Type)),
			Path:             strings.TrimSpace(spec.Path),
			URL:              strings.TrimSpace(spec.URL),
			DownloadOutbound: strings.ToLower(strings.TrimSpace(spec.DownloadOutbound)),
			SHA256:           strings.TrimSpace(spec.SHA256),
			UpdateInterval:   interval,
			CachePath:        strings.TrimSpace(spec.CachePath),
			MaxBytes:         spec.MaxBytes,
		})
	}
	return out, nil
}
