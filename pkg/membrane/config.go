package membrane

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type config struct {
	Publish     []publication    `yaml:"publish"`
	NamePrefix  string           `yaml:"name_prefix"`
	DNSResolver string           `yaml:"dns_resolver"`
	SSLInsecure bool             `yaml:"ssl_insecure"`
	Sealed      []string         `yaml:"sealed"`
	Readonly    []string         `yaml:"readonly"`
	Mounts      []directoryMount `yaml:"mounts"`
	Persist     []string         `yaml:"persist"`
	Args        []string         `yaml:"args"`
	Allow       []NetworkRule    `yaml:"allow"`
	Deny        []NetworkRule    `yaml:"deny"`
}

type directoryMount struct {
	Path string `yaml:"path"`
	Type string `yaml:"type"`
	Mode string `yaml:"mode"`
}

func (c *config) dnsResolver() string {
	if c.DNSResolver != "" {
		return c.DNSResolver
	}
	return "1.1.1.1"
}

// portRule is a port with an explicit transport protocol.
// Proto is "tcp" or "udp"; Port is the port number.
type portRule struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"` // "tcp" or "udp"
}

// NetworkRule represents a single entry in an allow or deny list.
// Type is one of "cidr", "host", "url", "any", or "host-pattern".
type NetworkRule struct {
	Type   string     `json:"type"`
	CIDR   string     `json:"cidr,omitempty"`
	Host   string     `json:"host,omitempty"`
	Ports  []portRule `json:"ports,omitempty"` // nil = any port
	Scheme string     `json:"scheme,omitempty"`
	Path   string     `json:"path,omitempty"`
	HTTP   []HTTPRule `json:"http,omitempty"`
}

type HTTPRule struct {
	Methods []string   `json:"methods,omitempty"`
	Paths   []PathRule `json:"paths,omitempty"`
}

type PathRule struct {
	Path string `json:"path"`
	Glob bool   `json:"glob,omitempty"`
}

var globLiteral = regexp.MustCompile(`^[a-zA-Z0-9._~-]+$`)

func (r *NetworkRule) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		return r.parseAuto(value.Value)
	case yaml.MappingNode:
		return r.parseMappingNode(value)
	default:
		return fmt.Errorf("allow entry must be a string or mapping")
	}
}

// validateHostPattern checks that a wildcard host pattern uses only full-label
// wildcards (e.g. *.example.com), rejecting mid-label wildcards like foo*bar.com.
func validateHostPattern(s string) error {
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if strings.Contains(label, "*") && label != "*" {
			return fmt.Errorf("invalid host pattern %q: wildcards may only appear as full labels (\"*.example.com\"), not within labels", s)
		}
	}
	return nil
}

func (r *NetworkRule) parseAuto(s string) error {
	// 0a. Bare * → any host
	if s == "*" {
		r.Type = "any"
		return nil
	}
	// 0b. Wildcard host pattern
	if strings.Contains(s, "*") {
		if err := validateHostPattern(s); err != nil {
			return err
		}
		r.Type = "host-pattern"
		r.Host = strings.ToLower(s)
		return nil
	}
	// 1. IP address → CIDR /32
	if net.ParseIP(s) != nil {
		r.Type = "cidr"
		r.CIDR = s + "/32"
		return nil
	}
	// 2. CIDR
	if _, _, err := net.ParseCIDR(s); err == nil {
		r.Type = "cidr"
		r.CIDR = s
		return nil
	}
	// 3. URL
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return fmt.Errorf("invalid URL %q: %w", s, err)
		}
		r.Type = "url"
		r.Scheme = u.Scheme
		r.Host = u.Hostname()
		r.Path = u.Path
		if portStr := u.Port(); portStr != "" {
			p, err := strconv.Atoi(portStr)
			if err != nil {
				return fmt.Errorf("invalid port in URL %q: %w", s, err)
			}
			r.Ports = []portRule{{Port: p, Proto: "tcp"}}
		} else if u.Scheme == "https" {
			r.Ports = []portRule{{Port: 443, Proto: "tcp"}}
		} else if u.Scheme == "http" {
			r.Ports = []portRule{{Port: 80, Proto: "tcp"}}
		}
		if r.Path != "" && r.Path != "/" {
			r.HTTP = []HTTPRule{
				{Paths: []PathRule{{Path: r.Path}}},
			}
		}
		return nil
	}
	// 4. Hostname (possibly with inline port)
	r.Type = "host"
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		r.Host = host
		p, err := strconv.Atoi(portStr)
		if err != nil {
			return fmt.Errorf("invalid port in %q: %w", s, err)
		}
		r.Ports = []portRule{{Port: p, Proto: "tcp"}}
	} else {
		r.Host = s
	}
	return nil
}

func (r *NetworkRule) parseMappingNode(value *yaml.Node) error {
	var destStr string
	var portsNode *yaml.Node
	var httpNode *yaml.Node

	for i := 0; i+1 < len(value.Content); i += 2 {
		key := value.Content[i].Value
		val := value.Content[i+1]
		switch key {
		case "dest":
			destStr = val.Value
		case "ports":
			portsNode = val
		case "http":
			httpNode = val
		}
	}

	if destStr == "" {
		return fmt.Errorf("allow mapping entry missing 'dest' key")
	}
	if err := r.parseAuto(destStr); err != nil {
		return err
	}

	if portsNode != nil {
		for _, n := range portsNode.Content {
			pr, err := parsePort(n.Value)
			if err != nil {
				return fmt.Errorf("invalid port %q: %w", n.Value, err)
			}
			r.Ports = appendUniquePort(r.Ports, pr)
		}
	}

	if httpNode != nil {
		r.HTTP = nil
		if httpNode.Kind != yaml.SequenceNode || httpNode.ShortTag() != "!!seq" {
			return fmt.Errorf("http must be a list")
		}
		for _, ruleNode := range httpNode.Content {
			if ruleNode.Kind != yaml.MappingNode || ruleNode.ShortTag() != "!!map" {
				return fmt.Errorf("HTTP rule must be a mapping")
			}
			var hr HTTPRule
			for i := 0; i+1 < len(ruleNode.Content); i += 2 {
				key := ruleNode.Content[i].Value
				val := ruleNode.Content[i+1]
				if val.Kind != yaml.SequenceNode || val.ShortTag() != "!!seq" {
					return fmt.Errorf("HTTP %s must be a list", key)
				}
				switch key {
				case "methods":
					for _, n := range val.Content {
						hr.Methods = append(hr.Methods, n.Value)
					}
				case "paths":
					for _, n := range val.Content {
						p := PathRule{Path: n.Value, Glob: n.ShortTag() == "!glob"}
						if n.Kind != yaml.ScalarNode {
							return fmt.Errorf("HTTP path must be a string")
						}
						if !p.Glob && (n.ShortTag() == "!!null" || n.Style&yaml.TaggedStyle != 0 && n.ShortTag() != "!!str") {
							return fmt.Errorf("invalid HTTP path tag %q", n.Tag)
						}
						if p.Glob && p.Path != "/" {
							effective := p.Path
							if !strings.HasPrefix(effective, "/") {
								// URL decoding must never introduce a wildcard in the base.
								if strings.Contains(r.Path, "*") {
									return fmt.Errorf("invalid glob base path %q", r.Path)
								}
								effective = strings.TrimRight(r.Path, "/") + "/" + effective
							}
							for _, part := range strings.Split(effective[1:], "/") {
								if part != "*" && (part == "." || part == ".." || !globLiteral.MatchString(part)) {
									return fmt.Errorf("invalid HTTP path glob %q", p.Path)
								}
							}
						}
						hr.Paths = append(hr.Paths, p)
					}
				default:
					return fmt.Errorf("unknown HTTP rule field %q", key)
				}
			}
			r.HTTP = append(r.HTTP, hr)
		}
	}

	return nil
}

// parsePort parses a port specifier of the form "443", "443/tcp", or "443/udp".
// A bare integer defaults to TCP. Proto must be "tcp" or "udp".
func parsePort(s string) (portRule, error) {
	proto := "tcp"
	portStr := s
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		portStr = s[:idx]
		proto = s[idx+1:]
		if proto != "tcp" && proto != "udp" {
			return portRule{}, fmt.Errorf("invalid protocol %q: must be tcp or udp", proto)
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return portRule{}, fmt.Errorf("invalid port number %q: %w", portStr, err)
	}
	return portRule{Port: p, Proto: proto}, nil
}

func appendUniquePort(s []portRule, pr portRule) []portRule {
	for _, x := range s {
		if x == pr {
			return s
		}
	}
	return append(s, pr)
}

// ParseAllowEntry parses a raw CLI --allow string into a NetworkRule.
func ParseAllowEntry(raw string) (NetworkRule, error) {
	var r NetworkRule
	return r, r.parseAuto(raw)
}

// loadConfig loads and merges local (~/.membrane/config.yaml) and workspace
// (.membrane.yaml) configs. Trusted workspace lists are appended to local lists.
// When skipGlobal is true, only the global config is skipped; trust still applies.
func loadConfig(workspaceDir string, skipGlobal bool) (*config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("get home dir: %w", err)
	}

	localPath := filepath.Join(home, ".membrane", "config.yaml")
	workspacePath, err := filepath.Abs(filepath.Join(workspaceDir, ".membrane.yaml"))
	if err != nil {
		return nil, fmt.Errorf("resolve workspace config path: %w", err)
	}

	base := config{}

	if !skipGlobal {
		localCfg, localErr := loadConfigFile(localPath)
		localMissing := os.IsNotExist(localErr)
		if localErr != nil && !localMissing {
			return nil, fmt.Errorf("load local config: %w", localErr)
		}
		if !localMissing {
			base = *localCfg
		}
	}

	data, workspaceErr := os.ReadFile(workspacePath)
	workspaceMissing := os.IsNotExist(workspaceErr)

	if workspaceErr != nil && !workspaceMissing {
		return nil, fmt.Errorf("load workspace config: %w", workspaceErr)
	}

	if !workspaceMissing {
		trusted, err := trustWorkspaceConfig(home, workspacePath, data)
		if err != nil {
			return nil, err
		}
		if trusted {
			workspace, err := parseConfig(workspacePath, data)
			if err != nil {
				return nil, fmt.Errorf("load workspace config: %w", err)
			}
			if workspace.NamePrefix != "" {
				base.NamePrefix = workspace.NamePrefix
			}
			if workspace.DNSResolver != "" {
				base.DNSResolver = workspace.DNSResolver
			}
			base.Sealed = append(base.Sealed, workspace.Sealed...)
			base.Readonly = append(base.Readonly, workspace.Readonly...)
			base.Mounts = append(base.Mounts, workspace.Mounts...)
			base.Args = append(base.Args, workspace.Args...)
			base.Publish = append(base.Publish, workspace.Publish...)
			base.Allow = append(base.Allow, workspace.Allow...)
			base.Deny = append(base.Deny, workspace.Deny...)
			base.Persist = append(base.Persist, workspace.Persist...)
		}
	}

	expandArgs(base.Args)
	return &base, nil
}

func loadConfigFile(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(path, data)
}

func parseConfig(filename string, data []byte) (*config, error) {
	cfg := &config{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	// Pointer entries retain YAML nulls that []NetworkRule would silently skip.
	// Validate denies separately so existing allow parsing stays unchanged.
	// Mount nodes preserve key presence and distinguish strings from nulls.
	var entries struct {
		Deny    []*NetworkRule         `yaml:"deny"`
		Mounts  []map[string]yaml.Node `yaml:"mounts"`
		Publish yaml.Node              `yaml:"publish"`
		Persist yaml.Node              `yaml:"persist"`
	}
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	if node := entries.Publish; node.Kind != 0 {
		if node.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("parse %s: publish must be a list", filename)
		}
		// YAML nulls can disappear from the decoded list and empty maps
		// can silently produce a zero-valued listener.
		for i, value := range node.Content {
			if value.ShortTag() != "!!str" || value.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("parse %s: publish[%d] must be a port mapping string", filename, i)
			}
		}
	}
	if node := entries.Persist; node.Kind != 0 {
		if node.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("parse %s: persist must be a list", filename)
		}
		for i, value := range node.Content {
			name := value.Value
			if value.ShortTag() != "!!str" || !path.IsAbs(name) || strings.ContainsAny(name, "\x00\r\n") ||
				slices.Contains(strings.Split(name, "/"), "..") || path.Clean(name) == "/" || strings.HasSuffix(name, "/.") {
				return nil, fmt.Errorf("parse %s: invalid absolute persist path at index %d: %q", filename, i, name)
			}
		}
	}
	for i, entry := range entries.Mounts {
		_, hasPath := entry["path"]
		_, hasType := entry["type"]
		if hasPath == hasType {
			return nil, fmt.Errorf("parse %s: mounts[%d]: specify exactly one of path or type", filename, i)
		}
		mount := &cfg.Mounts[i]
		field, value := "path", mount.Path
		if hasType {
			field, value = "type", mount.Type
		}
		node := entry[field]
		if node.ShortTag() != "!!str" || value == "" {
			return nil, fmt.Errorf("parse %s: mounts[%d]: %s must be a nonempty string", filename, i, field)
		}
		if hasType && mount.Type != "git-root" && mount.Type != "git-meta" {
			return nil, fmt.Errorf("parse %s: mounts[%d]: unsupported type %q: must be git-root or git-meta", filename, i, mount.Type)
		}
		mode, present := entry["mode"]
		if !present {
			mount.Mode = "rw"
		} else if mode.ShortTag() != "!!str" || (mount.Mode != "ro" && mount.Mode != "rw") {
			return nil, fmt.Errorf("parse %s: mounts[%d]: invalid mode %q: must be ro or rw", filename, i, mount.Mode)
		}
	}
	for i, rule := range entries.Deny {
		if rule == nil || rule.Type == "" || (rule.Type != "any" && rule.CIDR == "" && rule.Host == "") {
			return nil, fmt.Errorf("parse %s: deny[%d]: missing destination", filename, i)
		}
		for _, http := range rule.HTTP {
			for _, method := range http.Methods {
				if method == "" {
					return nil, fmt.Errorf("parse %s: deny[%d]: empty HTTP method", filename, i)
				}
			}
			for _, prefix := range http.Paths {
				if prefix.Path == "" {
					return nil, fmt.Errorf("parse %s: deny[%d]: empty HTTP path", filename, i)
				}
			}
		}
		if len(rule.HTTP) > 0 || strings.TrimRight(rule.Path, "/") != "" {
			for _, port := range rule.Ports {
				if port.Proto == "udp" {
					return nil, fmt.Errorf("parse %s: deny[%d]: UDP ports cannot be combined with HTTP or path constraints", filename, i)
				}
			}
		}
	}
	return cfg, nil
}

func expandArgs(args []string) {
	for i, arg := range args {
		args[i] = os.ExpandEnv(arg)
	}
}
