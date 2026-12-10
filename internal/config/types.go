// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package config defines the fr0ntier declarative configuration model.
//
// The whole firewall is described by a single JSON document. Administrators
// edit a *candidate* copy; a commit validates it, renders every subsystem and
// atomically replaces the *running* configuration (Palo Alto / Check Point
// style). The last N committed configurations are kept as versions.
package config

const SchemaVersion = 3

type Config struct {
	Meta          Meta           `json:"meta"`
	System        System         `json:"system"`
	Interfaces    []Interface    `json:"interfaces"`
	Zones         []Zone         `json:"zones"`
	Addresses     []Address      `json:"addresses"`
	AddressGroups []AddressGroup `json:"address_groups"`
	Services      []Service      `json:"services"`
	ServiceGroups []ServiceGroup `json:"service_groups"`
	Schedules     []Schedule     `json:"schedules"`
	Policies      []Policy       `json:"policies"`
	NAT           NAT            `json:"nat"`
	Routes        []Route        `json:"routes"`
	DHCP          DHCP           `json:"dhcp"`
	DNS           DNS            `json:"dns"`
	WireGuard     []WGTunnel     `json:"wireguard"`
	OpenVPN       []OpenVPN      `json:"openvpn"`
	IPsec         []IPsec        `json:"ipsec"`
	Users         []User         `json:"users"`
	UserGroups    []UserGroup    `json:"user_groups"`
	Auth          AuthSettings   `json:"authentication"`
	Email         EmailServer    `json:"email"`
	Proxy         ReverseProxy   `json:"proxy"`
	Firewall      Firewall       `json:"firewall"`
	Monitoring    Monitoring     `json:"monitoring"`
}

type Meta struct {
	Schema int `json:"schema"`
}

// ---------------------------------------------------------------- system

type System struct {
	Hostname    string         `json:"hostname"`
	Domain      string         `json:"domain"`
	Timezone    string         `json:"timezone"`
	NTPServers  []string       `json:"ntp_servers"`
	SSHPort     int            `json:"ssh_port"`
	LoginBanner string         `json:"login_banner"`
	Admin       AdminSettings  `json:"admin"`
	Commit      CommitSettings `json:"commit"`
	Update      UpdateSettings `json:"update"`
}

type AdminSettings struct {
	HTTPSPort         int      `json:"https_port"`
	TrustedHosts      []string `json:"trusted_hosts"`
	SessionTimeoutMin int      `json:"session_timeout_min"`
	LockoutAttempts   int      `json:"lockout_attempts"`
	LockoutMinutes    int      `json:"lockout_minutes"`
}

// UpdateSettings controls the built-in updater (fr0ntier releases published on
// GitHub, signed with the project's release key).
type UpdateSettings struct {
	AutoCheck bool   `json:"auto_check"` // look for a new release once a day
	Channel   string `json:"channel"`    // stable | beta (beta also offers pre-releases)
}

type CommitSettings struct {
	ConfirmByDefault  bool `json:"confirm_by_default"`
	ConfirmTimeoutMin int  `json:"confirm_timeout_min"`
	MaxVersions       int  `json:"max_versions"`
}

// ---------------------------------------------------------------- network

// Interface types.
const (
	IfPhysical = "physical"
	IfVLAN     = "vlan"
	IfBridge   = "bridge"
	IfWiFi     = "wifi"
	// wireguard / openvpn / ipsec interfaces are defined in their VPN sections
)

type Interface struct {
	Name        string         `json:"name"`
	Type        string         `json:"type"`
	Alias       string         `json:"alias"`
	Description string         `json:"description"`
	Enabled     bool           `json:"enabled"`
	Role        string         `json:"role"` // wan, lan, dmz, mgmt, undefined
	MAC         string         `json:"mac"`  // physical/wifi: stable naming match
	Parent      string         `json:"parent"`
	VLANID      int            `json:"vlan_id"`
	Members     []string       `json:"members"`
	Mode        string         `json:"mode"` // static, dhcp, none
	Addresses   []string       `json:"addresses"`
	Gateway     string         `json:"gateway"`
	IPv6Mode    string         `json:"ipv6_mode"` // none, static, slaac, dhcpv6
	Gateway6    string         `json:"gateway6"`
	MTU         int            `json:"mtu"`
	Metric      int            `json:"metric"`
	AllowAccess []string       `json:"allow_access"` // https ssh ping dns dhcp ntp prometheus
	EgressMbit  int            `json:"egress_shaping_mbit"`
	WiFi        WiFi           `json:"wifi"`
	Monitor     GatewayMonitor `json:"monitor"`
}

type WiFi struct {
	Mode     string `json:"mode"` // ap, client
	SSID     string `json:"ssid"`
	PSK      string `json:"psk"`
	Security string `json:"security"` // wpa2, wpa3, wpa2-wpa3
	Country  string `json:"country"`
	Band     string `json:"band"` // 2.4, 5
	Channel  int    `json:"channel"`
	Hidden   bool   `json:"hidden"`
}

type GatewayMonitor struct {
	Enabled     bool   `json:"enabled"`
	Target      string `json:"target"`
	IntervalSec int    `json:"interval_sec"`
	FailCount   int    `json:"fail_count"`
	Failover    bool   `json:"failover"`
}

type Zone struct {
	Name        string   `json:"name"`
	Interfaces  []string `json:"interfaces"`
	IntraZone   string   `json:"intrazone"` // allow, deny
	Description string   `json:"description"`
}

type Route struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Type        string `json:"type"` // unicast, blackhole, unreachable
	Description string `json:"description"`
}

// ---------------------------------------------------------------- objects

type Address struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // subnet, range, fqdn
	Value       string `json:"value"`
	Description string `json:"description"`
}

type AddressGroup struct {
	Name        string   `json:"name"`
	Members     []string `json:"members"`
	Description string   `json:"description"`
}

type Service struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"` // tcp, udp, tcp/udp, icmp, icmpv6, ip
	Ports       string `json:"ports"`    // "80,443,8000-8100"
	ICMPType    string `json:"icmp_type"`
	ProtoNumber int    `json:"proto_number"`
	Description string `json:"description"`
}

type ServiceGroup struct {
	Name        string   `json:"name"`
	Members     []string `json:"members"`
	Description string   `json:"description"`
}

type Schedule struct {
	Name        string   `json:"name"`
	Days        []string `json:"days"` // mon..sun
	Start       string   `json:"start"`
	End         string   `json:"end"`
	Description string   `json:"description"`
}

// ---------------------------------------------------------------- policy

type Policy struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	SrcIntf  []string `json:"src_intf"`
	DstIntf  []string `json:"dst_intf"`
	SrcAddr  []string `json:"src_addr"`
	DstAddr  []string `json:"dst_addr"`
	Service  []string `json:"service"`
	Schedule string   `json:"schedule"`
	Action   string   `json:"action"` // accept, deny, reject
	Log      bool     `json:"log"`
	NAT      bool     `json:"nat"`
	Groups   []string `json:"groups"` // identity: only VPN users of these user groups
	Comment  string   `json:"comment"`
}

type NAT struct {
	SNAT []SNATRule `json:"snat"`
	DNAT []DNATRule `json:"dnat"`
}

type SNATRule struct {
	ID          int      `json:"id"`
	Enabled     bool     `json:"enabled"`
	OutIntf     []string `json:"out_intf"`
	SrcAddr     []string `json:"src_addr"`
	DstAddr     []string `json:"dst_addr"`
	Translation string   `json:"translation"` // masquerade, snat, none
	ToAddress   string   `json:"to_address"`
	Comment     string   `json:"comment"`
}

type DNATRule struct {
	ID         int      `json:"id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	InIntf     []string `json:"in_intf"`
	Protocol   string   `json:"protocol"` // tcp, udp, tcp/udp
	ExtAddress string   `json:"ext_address"`
	ExtPort    string   `json:"ext_port"`
	IntAddress string   `json:"int_address"`
	IntPort    string   `json:"int_port"`
	SrcAddr    []string `json:"src_addr"`
	AutoPolicy bool     `json:"auto_policy"`
	Log        bool     `json:"log"`
	Comment    string   `json:"comment"`
}

// ---------------------------------------------------------------- services

type DHCP struct {
	Servers      []DHCPServer  `json:"servers"`
	StaticLeases []StaticLease `json:"static_leases"`
}

type DHCPServer struct {
	Interface  string   `json:"interface"`
	Enabled    bool     `json:"enabled"`
	RangeStart string   `json:"range_start"`
	RangeEnd   string   `json:"range_end"`
	LeaseTime  string   `json:"lease_time"`
	Gateway    string   `json:"gateway"`
	DNSServers []string `json:"dns_servers"`
	Domain     string   `json:"domain"`
	NTPServers []string `json:"ntp_servers"`
	IPv6RA     bool     `json:"ipv6_ra"`
	Options    []string `json:"options"`
}

type StaticLease struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	IP        string `json:"ip"`
	Interface string `json:"interface"`
}

type DNS struct {
	Enabled          bool         `json:"enabled"`
	Upstreams        []string     `json:"upstreams"`
	Bootstrap        []string     `json:"bootstrap"`
	Strategy         string       `json:"strategy"` // failover, parallel, round-robin
	CacheSize        int          `json:"cache_size"`
	MinTTL           int          `json:"min_ttl"`
	MaxTTL           int          `json:"max_ttl"`
	RegisterDHCP     bool         `json:"register_dhcp"`
	RebindProtection bool         `json:"rebind_protection"`
	RateLimitQPS     int          `json:"rate_limit_qps"`
	QueryLog         bool         `json:"query_log"`
	QueryLogDays     int          `json:"query_log_days"`
	AnonymizeClients bool         `json:"anonymize_clients"`
	Records          []DNSRecord  `json:"records"`
	Forwarders       []DNSForward `json:"forwarders"`
	Blocking         DNSBlocking  `json:"blocking"`
	BypassClients    []string     `json:"bypass_clients"`
}

type DNSRecord struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"` // A AAAA CNAME TXT MX PTR SRV
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

type DNSForward struct {
	Name    string   `json:"name"` // domain
	Servers []string `json:"servers"`
}

type DNSBlocking struct {
	Enabled     bool        `json:"enabled"`
	Mode        string      `json:"mode"` // null, nxdomain, refused
	UpdateHours int         `json:"update_hours"`
	Lists       []Blocklist `json:"lists"`
	Allow       []string    `json:"allow"`
	Deny        []string    `json:"deny"`
}

type Blocklist struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
}

// ---------------------------------------------------------------- VPN

type WGTunnel struct {
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Description  string   `json:"description"`
	PrivateKey   string   `json:"private_key"`
	ListenPort   int      `json:"listen_port"`
	Addresses    []string `json:"addresses"`
	MTU          int      `json:"mtu"`
	Role         string   `json:"role"`
	DefaultRoute bool     `json:"default_route"`
	Metric       int      `json:"metric"`
	Underlay     string   `json:"underlay"`
	AllowAccess  []string `json:"allow_access"`
	PublicHost   string   `json:"public_host"`
	ClientDNS    []string `json:"client_dns"`
	Peers        []WGPeer `json:"peers"`
}

type WGPeer struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	PublicKey       string   `json:"public_key"`
	PrivateKey      string   `json:"private_key"` // optional, kept only for client config export
	PresharedKey    string   `json:"preshared_key"`
	Endpoint        string   `json:"endpoint"`
	AllowedIPs      []string `json:"allowed_ips"`
	Keepalive       int      `json:"keepalive"`
	RouteAllowedIPs bool     `json:"route_allowed_ips"`
}

type OpenVPN struct {
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"` // server, client
	Description     string   `json:"description"`
	Proto           string   `json:"proto"`
	Port            int      `json:"port"`
	Network         string   `json:"network"`
	PushRoutes      []string `json:"push_routes"`
	PushDNS         bool     `json:"push_dns"`
	RedirectGateway bool     `json:"redirect_gateway"`
	Cipher          string   `json:"cipher"`
	PublicHost      string   `json:"public_host"`
	MaxClients      int      `json:"max_clients"`
	Role            string   `json:"role"`
	// Auth selects how remote users authenticate on a server:
	//   certificate          - device certificates only (Clients)
	//   password             - username + password (+ 2FA), no client certificate
	//   certificate+password - per-user certificate and password (+ 2FA)
	Auth           string          `json:"auth"`
	UserGroups     []string        `json:"user_groups"`   // groups allowed to connect; empty = every user
	SessionHours   int             `json:"session_hours"` // re-authentication interval (auth token lifetime)
	MultipleLogins bool            `json:"multiple_logins"`
	ClientToClient bool            `json:"client_to_client"`
	Clients        []OpenVPNClient `json:"clients"`
	ClientConfig   string          `json:"client_config"`
}

type OpenVPNClient struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type IPsec struct {
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	Description   string   `json:"description"`
	IfID          int      `json:"if_id"`
	LocalAddress  string   `json:"local_address"`
	RemoteAddress string   `json:"remote_address"`
	LocalID       string   `json:"local_id"`
	RemoteID      string   `json:"remote_id"`
	PSK           string   `json:"psk"`
	IKEProposals  string   `json:"ike_proposals"`
	ESPProposals  string   `json:"esp_proposals"`
	LocalSubnets  []string `json:"local_subnets"`
	RemoteSubnets []string `json:"remote_subnets"`
	StartAction   string   `json:"start_action"` // start, trap, none
	DPDDelay      int      `json:"dpd_delay"`
	Role          string   `json:"role"`
}

// ---------------------------------------------------------------- users & authentication

// User is a local remote-access user (OpenVPN) that can also be referenced by
// identity-based firewall policies through its groups.
type User struct {
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	FullName    string   `json:"full_name"`
	Email       string   `json:"email"`
	Password    string   `json:"password"`    // PBKDF2 hash; plain text is hashed when saved
	TwoFactor   string   `json:"two_factor"`  // none, totp, email
	TOTPSecret  string   `json:"totp_secret"` // base32, generated automatically
	Groups      []string `json:"groups"`
	Expires     string   `json:"expires"`     // YYYY-MM-DD; empty = never
	VPNAddress  string   `json:"vpn_address"` // optional fixed OpenVPN tunnel address
	Description string   `json:"description"`
}

type UserGroup struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// AuthSettings tune remote-user authentication.
type AuthSettings struct {
	LockoutAttempts   int    `json:"lockout_attempts"`
	LockoutMinutes    int    `json:"lockout_minutes"`
	PasswordMinLength int    `json:"password_min_length"`
	TOTPIssuer        string `json:"totp_issuer"` // name shown in authenticator apps
	EmailCodeLength   int    `json:"email_code_length"`
	EmailCodeTTLSec   int    `json:"email_code_ttl_sec"`
}

// EmailServer is the outgoing mail server used for e-mail one-time codes,
// authenticator activation e-mails and (optionally) alert notifications.
type EmailServer struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // starttls, tls, none
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	FromName string `json:"from_name"`
}

// ---------------------------------------------------------------- reverse proxy

// ReverseProxy publishes internal web services by host name through nginx,
// with automatic Let's Encrypt certificates.
type ReverseProxy struct {
	Settings ProxySettings `json:"settings"`
	Hosts    []ProxyHost   `json:"hosts"`
}

type ProxySettings struct {
	Enabled     bool     `json:"enabled"`
	Interfaces  []string `json:"interfaces"` // interfaces / zones where the proxy ports are opened
	HTTPPort    int      `json:"http_port"`
	HTTPSPort   int      `json:"https_port"`
	ACMEEmail   string   `json:"acme_email"`
	ACMEStaging bool     `json:"acme_staging"`
}

// ProxyHost is one published site.
type ProxyHost struct {
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	Domains     []string `json:"domains"`
	Upstreams   []string `json:"upstreams"` // http://192.168.10.5:8080, https://nas.lan:5001
	Balance     string   `json:"balance"`   // round_robin, least_conn, ip_hash
	TLS         string   `json:"tls"`       // acme, self_signed, custom, none
	Certificate string   `json:"certificate"`
	PrivateKey  string   `json:"private_key"`
	ForceHTTPS  bool     `json:"force_https"`
	HSTS        bool     `json:"hsts"`
	HTTP2       bool     `json:"http2"`
	WebSockets  bool     `json:"websockets"`
	VerifyTLS   bool     `json:"verify_upstream_tls"`
	AllowFrom   []string `json:"allow_from"` // addresses allowed to connect; empty = anyone
	BasicAuth   []string `json:"basic_auth"` // user:password (password hashed when saved)
	MaxBodyMB   int      `json:"max_body_mb"`
	TimeoutSec  int      `json:"timeout_sec"`
	Headers     []string `json:"headers"` // extra response headers "Name: value"
	Advanced    string   `json:"advanced"`
	Description string   `json:"description"`
}

// ---------------------------------------------------------------- firewall settings

type Firewall struct {
	LogDefaultDeny  bool   `json:"log_default_deny"`
	LogBackend      string `json:"log_backend"` // nflog, kmsg
	LogRate         int    `json:"log_rate"`    // log entries/s per rule
	FastPath        bool   `json:"fastpath"`
	MSSClamp        bool   `json:"mss_clamp"`
	ConntrackMax    int    `json:"conntrack_max"`
	SynFloodProtect bool   `json:"synflood_protect"`
	SynFloodRate    int    `json:"synflood_rate"`
	StrictRPF       bool   `json:"strict_rpf"`
	IPv6Forwarding  bool   `json:"ipv6_forwarding"`
	ICMPRate        int    `json:"icmp_rate"`
}

// ---------------------------------------------------------------- monitoring

type Monitoring struct {
	IntervalSec int        `json:"interval_sec"`
	RawHours    int        `json:"raw_hours"`
	MinuteDays  int        `json:"minute_days"`
	FiveMinDays int        `json:"fivemin_days"`
	HourDays    int        `json:"hour_days"`
	LogDays     int        `json:"log_days"`
	LogMaxMB    int        `json:"log_max_mb"`
	FlowLog     bool       `json:"flow_log"`
	SMART       bool       `json:"smart"`
	Sessions    bool       `json:"sessions"`
	Alerts      []Alert    `json:"alerts"`
	Notifiers   []Notifier `json:"notifiers"`
	Exporters   []Exporter `json:"exporters"`
}

type Alert struct {
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Metric    string   `json:"metric"`
	Labels    string   `json:"labels"` // "iface=wan1" or "" for any
	Operator  string   `json:"operator"`
	Threshold float64  `json:"threshold"`
	ForSec    int      `json:"for_sec"`
	Severity  string   `json:"severity"` // info, warning, critical
	Notify    []string `json:"notify"`
}

type Notifier struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"` // webhook, slack, discord, telegram, ntfy, email
	URL      string `json:"url"`
	Token    string `json:"token"`
	ChatID   string `json:"chat_id"`
	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"`
}

type Exporter struct {
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	Type        string   `json:"type"`    // prometheus, influxdb, graphite, syslog, http, file
	Streams     []string `json:"streams"` // metrics, firewall, dns, audit, alert, flow, system
	Address     string   `json:"address"`
	URL         string   `json:"url"`
	Protocol    string   `json:"protocol"` // udp, tcp, tls
	Format      string   `json:"format"`
	Token       string   `json:"token"`
	Username    string   `json:"username"`
	Password    string   `json:"password"`
	Org         string   `json:"org"`
	Bucket      string   `json:"bucket"`
	Database    string   `json:"database"`
	Prefix      string   `json:"prefix"`
	Path        string   `json:"path"`
	IntervalSec int      `json:"interval_sec"`
	AllowFrom   []string `json:"allow_from"`
	TLSInsecure bool     `json:"tls_insecure"`
	Header      string   `json:"header"`
	KeepDays    int      `json:"keep_days"`
}
