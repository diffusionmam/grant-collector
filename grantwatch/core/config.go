package core

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// The default sources ship inside the binary, so the Vercel functions need no
// config file at runtime. Edit core/config.json and redeploy to change them.
//
//go:embed config.json
var defaultConfigJSON []byte

// ProductToken is how grantwatch identifies itself in its user agent and
// which robots.txt groups it obeys.
const ProductToken = "grantwatch"

// Duration lets the config file say "1h" or "90s" instead of nanoseconds.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf(`durations must be strings like "1h": %w`, err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// Source is one page or feed that a watcher agent polls.
type Source struct {
	Name         string   `json:"name"`
	Ministry     string   `json:"ministry"`
	URL          string   `json:"url"`
	FallbackURLs []string `json:"fallback_urls"`  // tried in order when the main URL fails
	Kind         string   `json:"kind"`           // "html" (default) or "rss"
	Keywords     []string `json:"keywords"`       // replaces the global keyword list when set
	Require      []string `json:"require"`        // if set, an item must ALSO contain one of these
	MatchAll     bool     `json:"match_all"`      // alert on every new link, skip keyword filtering
	SameHostOnly bool     `json:"same_host_only"` // ignore links that point to other sites
	InsecureTLS  bool     `json:"insecure_tls"`   // last resort; AIA fetching fixes most chain problems
}

type AnalystConfig struct {
	Enabled  bool   `json:"enabled"`
	Model    string `json:"model"`
	Effort   string `json:"effort"` // output_config.effort: low, medium, high, xhigh or max
	Workers  int    `json:"workers"`
	MaxDocMB int    `json:"max_doc_mb"`
}

type Config struct {
	Interval        Duration      `json:"interval"`
	Jitter          Duration      `json:"jitter"`
	Timeout         Duration      `json:"timeout"`
	Contact         string        `json:"contact"`    // URL or email added to the user agent so site admins can reach you
	UserAgent       string        `json:"user_agent"` // overrides the generated user agent entirely
	StateFile       string        `json:"state_file"`
	FindingsFile    string        `json:"findings_file"`
	AlertOnFirstRun bool          `json:"alert_on_first_run"`
	Keywords        []string      `json:"keywords"`
	Analyst         AnalystConfig `json:"analyst"`
	Sources         []Source      `json:"sources"`
}

// LoadConfig reads path, or the GRANTWATCH_CONFIG_JSON environment variable,
// or the built-in defaults, in that order of preference.
func LoadConfig(path string) (*Config, error) {
	raw := defaultConfigJSON
	switch {
	case path != "":
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = b
	case os.Getenv("GRANTWATCH_CONFIG_JSON") != "":
		raw = []byte(os.Getenv("GRANTWATCH_CONFIG_JSON"))
	}
	return ParseConfig(raw)
}

func ParseConfig(raw []byte) (*Config, error) {
	cfg := &Config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.applyDefaults()
	return cfg, cfg.validate()
}

// UserAgentString identifies grantwatch honestly. The "Mozilla/5.0
// (compatible; ...)" form is the convention well-behaved crawlers use, and it
// gets past firewall rules that reject any client not shaped like a browser,
// without pretending to be one.
func (c *Config) UserAgentString() string {
	if c.UserAgent != "" {
		return c.UserAgent
	}
	ua := "Mozilla/5.0 (compatible; " + ProductToken + "/2.0; public grant monitor; hourly"
	if c.Contact != "" {
		ua += "; +" + c.Contact
	}
	return ua + ")"
}

func (c *Config) applyDefaults() {
	if c.Interval.Duration == 0 {
		c.Interval.Duration = time.Hour
	}
	if c.Jitter.Duration == 0 {
		c.Jitter.Duration = 2 * time.Minute
	}
	if c.Timeout.Duration == 0 {
		c.Timeout.Duration = 40 * time.Second
	}
	if c.StateFile == "" {
		c.StateFile = "state.json"
	}
	if c.FindingsFile == "" {
		c.FindingsFile = "findings.jsonl"
	}
	if c.Analyst.Model == "" {
		c.Analyst.Model = "claude-haiku-5-5"
	}
	if c.Analyst.Effort == "" {
		c.Analyst.Effort = "low"
	}
	if c.Analyst.Workers <= 0 {
		c.Analyst.Workers = 2
	}
	if c.Analyst.MaxDocMB <= 0 {
		c.Analyst.MaxDocMB = 20
	}
	for i := range c.Sources {
		if c.Sources[i].Kind == "" {
			c.Sources[i].Kind = "html"
		}
	}
}

func (c *Config) validate() error {
	if len(c.Sources) == 0 {
		return errors.New("config has no sources")
	}
	if c.Interval.Duration < time.Minute {
		return errors.New("interval below 1m is not allowed; be polite to government servers")
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if s.Name == "" || s.URL == "" {
			return fmt.Errorf("every source needs a name and a url (got name=%q)", s.Name)
		}
		if seen[s.Name] {
			return fmt.Errorf("duplicate source name %q", s.Name)
		}
		seen[s.Name] = true
		if s.Kind != "html" && s.Kind != "rss" {
			return fmt.Errorf("source %q: kind must be \"html\" or \"rss\"", s.Name)
		}
	}
	return nil
}
