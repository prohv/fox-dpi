package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"fox-dpi/internal/flow"
	"go.yaml.in/yaml/v3"
)

type Rule struct {
	ID          string
	Description string
	Severity    string
	Protocol    string
	Domain      string
	Process     string
	JA4         string
	CIDR        string
	Port        uint16
	MinBytes    uint64 `yaml:"min_bytes"`
	Novel       bool
	Cooldown    time.Duration
	prefix      netip.Prefix
}
type Rules struct {
	Version int
	Rules   []Rule
}

var validJA4 = regexp.MustCompile("^[tq][0-9s]{2}[di][0-9]{4}[a-zA-Z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")
var validID = regexp.MustCompile("^[A-Z][A-Z0-9_]{1,63}$")

func LoadRules(path string) (*Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseRules(f)
}
func parseRules(reader io.Reader) (*Rules, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, 65537))
	if err != nil {
		return nil, err
	}
	if len(raw) > 65536 {
		return nil, errors.New("rules exceed 64 KiB")
	}
	var root yaml.Node
	if err = yaml.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	var check func(*yaml.Node, int) error
	check = func(n *yaml.Node, depth int) error {
		if depth > 4 || n.Kind == yaml.AliasNode || n.Anchor != "" || len(n.Value) > 256 {
			return errors.New("rules require flat fields, no aliases, and values <=256 bytes")
		}
		for _, child := range n.Content {
			if err := check(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err = check(&root, 0); err != nil {
		return nil, err
	}
	var set Rules
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err = d.Decode(&set); err != nil {
		return nil, err
	}
	if d.Decode(&yaml.Node{}) != io.EOF || set.Version != 1 || len(set.Rules) == 0 || len(set.Rules) > 48 {
		return nil, errors.New("expected one version 1 document with 1..48 rules")
	}
	used := map[string]bool{"UNUSUAL_TRANSFER": true}
	for _, v := range knownAlertRules {
		used[v.rule] = true
	}
	for i := range set.Rules {
		r := &set.Rules[i]
		if !validID.MatchString(r.ID) || used[r.ID] {
			return nil, fmt.Errorf("invalid, duplicate or reserved rule ID %q", r.ID)
		}
		used[r.ID] = true
		if r.Severity != "INFO" && r.Severity != "WARN" && r.Severity != "HIGH" {
			return nil, fmt.Errorf("%s: invalid severity", r.ID)
		}
		if r.Cooldown < 0 || r.Cooldown > 24*time.Hour {
			return nil, fmt.Errorf("%s: cooldown outside 0..24h", r.ID)
		}
		switch r.Protocol {
		case "", "HTTP", "TLS", "QUIC", "DNS", "SSH", "NTP", "STUN", "SSDP", "DHCP":
		default:
			return nil, fmt.Errorf("%s: unsupported protocol", r.ID)
		}
		if r.Domain != "" {
			r.Domain = strings.ToLower(strings.TrimSuffix(r.Domain, "."))
			if r.Domain == "" || strings.HasPrefix(r.Domain, ".") || strings.ContainsAny(r.Domain, " */:") {
				return nil, fmt.Errorf("%s: invalid domain", r.ID)
			}
		}
		if r.CIDR != "" {
			r.prefix, err = netip.ParsePrefix(r.CIDR)
			if err != nil {
				return nil, err
			}
		}
		if r.Process == "" && r.Domain == "" && r.Protocol == "" && r.Port == 0 && r.CIDR == "" && r.JA4 == "" && r.MinBytes == 0 && !r.Novel {
			return nil, fmt.Errorf("%s: missing condition", r.ID)
		}
		if strings.ContainsAny(r.Description, "\r\n\x1b") {
			return nil, fmt.Errorf("%s: invalid description", r.ID)
		}
		if r.JA4 != "" && !validJA4.MatchString(r.JA4) {
			return nil, fmt.Errorf("%s: expected a TLS or QUIC JA4 fingerprint", r.ID)
		}
		if r.Description == "" {
			r.Description = r.ID
		}
	}
	return &set, nil
}
func (r *Rule) matches(f *flow.Flow, novel bool) bool {
	m := f.L7Metadata
	if r.Protocol != "" && r.Protocol != m.Protocol || r.Port != 0 && r.Port != f.ResponderPort() ||
		r.prefix.IsValid() && !r.prefix.Contains(f.ResponderIP()) || r.MinBytes > f.ClientBytes ||
		r.JA4 != "" && m.Details["ja4"] != r.JA4 || r.Novel && !novel {
		return false
	}
	if r.Process != "" && (f.Observation == nil || f.Observation.Status != "matched" || !strings.EqualFold(r.Process, f.Observation.Name)) {
		return false
	}
	if r.Domain != "" {
		host := strings.TrimSuffix(strings.ToLower(m.Host), ".")
		if host != r.Domain && !strings.HasSuffix(host, "."+r.Domain) {
			return false
		}
	}
	return true
}
