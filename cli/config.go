package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config drives the hook runtime. Values resolve as env > user file > managed
// file > default — except in managed mode (see loadConfig), where the org key
// and its data-plane URL cannot be overridden by the developer.
type Config struct {
	// DataURL is the TrustGuard data-plane base URL (serves /v1/evaluate).
	DataURL string `json:"data_url"`
	// APIKey is a collector API key (tgk_…). In enterprise deployments this is
	// the org-wide Windsurf collector key, provisioned by MDM — employees do
	// not need a NeuralTrust account.
	APIKey string `json:"api_key"`
	// FailMode decides the verdict when TrustGuard is unreachable or errors:
	// "open" allows, "closed" blocks.
	FailMode string `json:"fail_mode"`
	// AskAction maps an `ask` verdict (a gate asking for confirmation).
	// Cascade has no approval prompt, so "deny" (default) blocks the action
	// and "allow" lets it through with a notice.
	AskAction string `json:"ask_action"`
	// TransformAction maps a `transform` verdict (DLP found PII/secrets; hooks
	// cannot rewrite content): "deny" (default) or "allow". "ask" is accepted
	// and follows ask_action.
	TransformAction string `json:"transform_action"`
	// ReportNotice prints a notice when findings are report-only. Cascade
	// shows it when the hook is configured with show_output.
	ReportNotice *bool `json:"report_notice"`
	// TimeoutMS bounds each /v1/evaluate call.
	TimeoutMS int `json:"timeout_ms"`
	// MaxContentBytes truncates tool content sent to the guard.
	MaxContentBytes int `json:"max_content_bytes"`
	// ConsumerID is sent as consumer_id. Cascade does not put the user in the
	// hook payload, so MDM sets this per device or per user.
	ConsumerID string `json:"consumer_id"`
	// DevinBlockMode selects how a block is returned to Devin Local: "json"
	// (default) answers with decision:"block" on stdout, "exit2" writes the
	// reason to stderr and exits 2. Both are documented; which one Devin
	// honours per event is confirmed by the migration spike.
	DevinBlockMode string `json:"devin_block_mode"`
	// Events disables individual hook events, e.g. {"pre_read_code": false}.
	Events map[string]bool `json:"events"`
	// Broker is "auto" (default): when the TrustSensor endpoint agent serves
	// this hook on the device, evaluate through its local broker, which
	// authenticates the device and the person and needs no api_key. "off"
	// always evaluates with api_key.
	Broker string `json:"broker"`
	// BrokerEndpoint replaces the broker's socket (or pipe) path; for tests.
	BrokerEndpoint string `json:"broker_endpoint"`

	// managed is set when the MDM system file shipped an org API key or a
	// broker setting. Locked fields then refuse user-file and env overrides so
	// a developer cannot disable or redirect the org firewall.
	managed bool
}

const (
	defaultDataURL         = "http://localhost:8081"
	defaultFailMode        = "open"
	defaultAskAction       = "deny"
	defaultTransformAction = "deny"
	defaultTimeoutMS       = 5000
	blockModeJSON          = "json"
	blockModeExit2         = "exit2"
	defaultMaxContentBytes = 256 * 1024
)

func defaultConfigPath() string {
	if p := os.Getenv("TRUSTGUARD_WINDSURF_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".trustguard", "windsurf.json")
}

// systemConfigPath is the managed (MDM-deployed) config location.
func systemConfigPath() string {
	if p := os.Getenv("TRUSTGUARD_WINDSURF_SYSTEM_CONFIG"); p != "" {
		return p
	}
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/TrustGuard/windsurf.json"
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "TrustGuard", "windsurf.json")
	default:
		return "/etc/trustguard/windsurf.json"
	}
}

// loadConfig layers configuration for two deployment modes:
//
//   - Managed (enterprise): the MDM system file carries an api_key or a
//     broker setting. The key, its data_url, fail_mode and the broker
//     settings are locked — user file and env cannot replace them. Soft prefs
//     (timeout, ask/transform actions, events, consumer_id) still layer
//     normally.
//   - Local / BYO: no managed key. User file then env win.
func loadConfig() Config {
	cfg := Config{}
	if raw, err := os.ReadFile(systemConfigPath()); err == nil {
		_ = json.Unmarshal(raw, &cfg)
		if strings.TrimSpace(cfg.APIKey) != "" || strings.TrimSpace(cfg.Broker) != "" {
			cfg.managed = true
		}
	}

	overlay := Config{}
	if path := defaultConfigPath(); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
	}
	applyOverlay(&cfg, overlay)
	applyEnv(&cfg)
	cfg.applyDefaults()
	return cfg
}

func applyOverlay(cfg *Config, overlay Config) {
	if overlay.DataURL != "" && !cfg.managed {
		cfg.DataURL = overlay.DataURL
	}
	if overlay.APIKey != "" && !cfg.managed {
		cfg.APIKey = overlay.APIKey
	}
	if overlay.FailMode != "" && !cfg.managed {
		cfg.FailMode = overlay.FailMode
	}
	if overlay.Broker != "" && !cfg.managed {
		cfg.Broker = overlay.Broker
	}
	if overlay.BrokerEndpoint != "" && !cfg.managed {
		cfg.BrokerEndpoint = overlay.BrokerEndpoint
	}
	if overlay.AskAction != "" {
		cfg.AskAction = overlay.AskAction
	}
	if overlay.TransformAction != "" {
		cfg.TransformAction = overlay.TransformAction
	}
	if overlay.ReportNotice != nil {
		cfg.ReportNotice = overlay.ReportNotice
	}
	if overlay.TimeoutMS > 0 {
		cfg.TimeoutMS = overlay.TimeoutMS
	}
	if overlay.MaxContentBytes > 0 {
		cfg.MaxContentBytes = overlay.MaxContentBytes
	}
	if overlay.ConsumerID != "" {
		cfg.ConsumerID = overlay.ConsumerID
	}
	if overlay.DevinBlockMode != "" {
		cfg.DevinBlockMode = overlay.DevinBlockMode
	}
	if overlay.Events != nil {
		cfg.Events = overlay.Events
	}
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("TRUSTGUARD_DATA_URL"); v != "" && !cfg.managed {
		cfg.DataURL = v
	}
	if v := os.Getenv("TRUSTGUARD_API_KEY"); v != "" && !cfg.managed {
		cfg.APIKey = v
	}
	if v := os.Getenv("TRUSTGUARD_FAIL_MODE"); v != "" && !cfg.managed {
		cfg.FailMode = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER"); v != "" && !cfg.managed {
		cfg.Broker = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER_ENDPOINT"); v != "" && !cfg.managed {
		cfg.BrokerEndpoint = v
	}
	if v := os.Getenv("TRUSTGUARD_ASK_ACTION"); v != "" {
		cfg.AskAction = v
	}
	if v := os.Getenv("TRUSTGUARD_TRANSFORM_ACTION"); v != "" {
		cfg.TransformAction = v
	}
	if v := os.Getenv("TRUSTGUARD_TIMEOUT_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil {
			cfg.TimeoutMS = ms
		}
	}
	if v := os.Getenv("TRUSTGUARD_CONSUMER_ID"); v != "" {
		cfg.ConsumerID = v
	}
	if v := os.Getenv("TRUSTGUARD_DEVIN_BLOCK_MODE"); v != "" {
		cfg.DevinBlockMode = v
	}
}

func (c *Config) applyDefaults() {
	if c.DataURL == "" {
		c.DataURL = defaultDataURL
	}
	if c.FailMode != "closed" {
		c.FailMode = defaultFailMode
	}
	if c.Broker != "off" {
		c.Broker = "auto"
	}
	switch c.AskAction {
	case "deny", "allow":
	default:
		c.AskAction = defaultAskAction
	}
	switch c.TransformAction {
	case "ask":
		c.TransformAction = c.AskAction
	case "deny", "allow":
	default:
		c.TransformAction = defaultTransformAction
	}
	if c.TimeoutMS <= 0 {
		c.TimeoutMS = defaultTimeoutMS
	}
	if c.MaxContentBytes <= 0 {
		c.MaxContentBytes = defaultMaxContentBytes
	}
	if c.DevinBlockMode != blockModeExit2 {
		c.DevinBlockMode = blockModeJSON
	}
}

// brokerEndpoint is where to look for the TrustSensor broker; empty when it
// is off.
func (c *Config) brokerEndpoint() string {
	if c.Broker == "off" {
		return ""
	}
	if c.BrokerEndpoint != "" {
		return c.BrokerEndpoint
	}
	return defaultBrokerEndpoint()
}

func (c *Config) timeout() time.Duration {
	return time.Duration(c.TimeoutMS) * time.Millisecond
}

func (c *Config) eventEnabled(name string) bool {
	if c.Events == nil {
		return true
	}
	enabled, found := c.Events[name]
	return !found || enabled
}

func (c *Config) reportNotice() bool {
	return c.ReportNotice == nil || *c.ReportNotice
}
