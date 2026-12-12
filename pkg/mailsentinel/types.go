package mailsentinel

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// --------------------------------------------------------------------------
// Enums and Constants
// --------------------------------------------------------------------------

// Severity represents the severity level of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Weight returns the default score deduction weight for a severity level.
// Critical: up to 40, High: up to 25, Medium: up to 10, Low: up to 3, Info: 0.
func (s Severity) Weight() float64 {
	switch s {
	case SeverityCritical:
		return 40
	case SeverityHigh:
		return 25
	case SeverityMedium:
		return 10
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 0
	default:
		return 0
	}
}

// FindingCategory classifies a finding into a domain of concern.
type FindingCategory string

const (
	CategorySyntax         FindingCategory = "syntax"
	CategoryDNS            FindingCategory = "dns"
	CategoryEmail          FindingCategory = "email"
	CategoryDomain         FindingCategory = "domain"
	CategoryReputation     FindingCategory = "reputation"
	CategoryAuthentication FindingCategory = "authentication"
	CategorySPF            FindingCategory = "spf"
	CategoryDKIM           FindingCategory = "dkim"
	CategoryDMARC          FindingCategory = "dmarc"
	CategoryBIMI           FindingCategory = "bimi"
	CategoryMTASTS         FindingCategory = "mta_sts"
	CategoryTLSRPT         FindingCategory = "tls_rpt"
	CategoryThreat         FindingCategory = "threat"
	CategoryIP             FindingCategory = "ip"
	CategoryInfrastructure FindingCategory = "infrastructure"
	CategoryPrivacy        FindingCategory = "privacy"
)

// ScoreCategory identifies which scoring dimension a score belongs to.
type ScoreCategory string

const (
	ScoreEmailQuality       ScoreCategory = "email_quality"
	ScoreDomainSecurity     ScoreCategory = "domain_security"
	ScoreIPReputation       ScoreCategory = "ip_reputation"
	ScoreAuthentication     ScoreCategory = "authentication"
	ScoreThreatIntelligence ScoreCategory = "threat_intelligence"
	ScoreOverall            ScoreCategory = "overall"
)

// --------------------------------------------------------------------------
// Core Building Blocks
// --------------------------------------------------------------------------

// Evidence represents a single piece of evidence supporting a finding.
type Evidence struct {
	Source      string    `json:"source"`
	Key         string    `json:"key"`
	Value       string    `json:"value"`
	Description string    `json:"description,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

// Finding represents a single observation, warning, or issue discovered
// during a check. Every finding includes evidence, confidence, and a
// recommendation.
type Finding struct {
	ID             string          `json:"id"`
	Category       FindingCategory `json:"category"`
	Severity       Severity        `json:"severity"`
	Title          string          `json:"title"`
	Description    string          `json:"description"`
	Evidence       []Evidence      `json:"evidence"`
	Confidence     float64         `json:"confidence"` // 0.0 to 1.0
	Recommendation string          `json:"recommendation,omitempty"`
	Limitations    []string        `json:"limitations,omitempty"`
	Timestamp      time.Time       `json:"timestamp"`
}

// ScoreComponent represents one weighted factor contributing to a Score.
type ScoreComponent struct {
	Name        string  `json:"name"`
	Score       float64 `json:"score"`  // 0–100
	Weight      float64 `json:"weight"` // 0.0–1.0
	Impact      float64 `json:"impact"` // Points deducted
	Description string  `json:"description"`
}

// Score represents an explainable 0–100 score.
// 100 = healthy / low observed risk.
// 0 = very high observed risk.
type Score struct {
	Value       float64          `json:"value"` // 0–100
	Category    ScoreCategory    `json:"category"`
	Confidence  float64          `json:"confidence"` // 0.0–1.0
	Components  []ScoreComponent `json:"components,omitempty"`
	Explanation string           `json:"explanation"`
	Timestamp   time.Time        `json:"timestamp"`
}

// CheckMetadata provides provenance and timing information for a check.
type CheckMetadata struct {
	CheckedAt   time.Time `json:"checked_at"`
	DurationMs  int64     `json:"duration_ms"`
	DNSResolver string    `json:"dns_resolver,omitempty"`
	Providers   []string  `json:"providers,omitempty"`
	Cached      bool      `json:"cached"`
	Limitations []string  `json:"limitations,omitempty"`
}

// --------------------------------------------------------------------------
// DNS Record Types
// --------------------------------------------------------------------------

// MXRecord represents a mail exchange DNS record.
type MXRecord struct {
	Host     string   `json:"host"`
	Priority uint16   `json:"priority"`
	IPs      []string `json:"ips,omitempty"`
}

// CAARecord represents a Certification Authority Authorization DNS record.
type CAARecord struct {
	Flag  uint8  `json:"flag"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// SOARecord represents a Start of Authority DNS record.
type SOARecord struct {
	PrimaryNS  string `json:"primary_ns"`
	AdminEmail string `json:"admin_email"`
	Serial     uint32 `json:"serial"`
	Refresh    uint32 `json:"refresh"`
	Retry      uint32 `json:"retry"`
	Expire     uint32 `json:"expire"`
	MinTTL     uint32 `json:"min_ttl"`
}

// DNSRecords contains all DNS record types for a domain.
type DNSRecords struct {
	A     []string    `json:"a,omitempty"`
	AAAA  []string    `json:"aaaa,omitempty"`
	MX    []MXRecord  `json:"mx,omitempty"`
	NS    []string    `json:"ns,omitempty"`
	TXT   []string    `json:"txt,omitempty"`
	CAA   []CAARecord `json:"caa,omitempty"`
	SOA   *SOARecord  `json:"soa,omitempty"`
	CNAME string      `json:"cname,omitempty"`
}

// --------------------------------------------------------------------------
// SPF Types
// --------------------------------------------------------------------------

// SPFQualifier represents the qualifier prefix of an SPF mechanism.
type SPFQualifier string

const (
	SPFPass     SPFQualifier = "+"
	SPFFail     SPFQualifier = "-"
	SPFSoftFail SPFQualifier = "~"
	SPFNeutral  SPFQualifier = "?"
)

// SPFMechanismType identifies the type of an SPF mechanism.
type SPFMechanismType string

const (
	SPFMechAll     SPFMechanismType = "all"
	SPFMechInclude SPFMechanismType = "include"
	SPFMechA       SPFMechanismType = "a"
	SPFMechMX      SPFMechanismType = "mx"
	SPFMechPTR     SPFMechanismType = "ptr"
	SPFMechIP4     SPFMechanismType = "ip4"
	SPFMechIP6     SPFMechanismType = "ip6"
	SPFMechExists  SPFMechanismType = "exists"
)

// SPFMechanism represents a single mechanism in an SPF record.
type SPFMechanism struct {
	Qualifier SPFQualifier     `json:"qualifier"`
	Type      SPFMechanismType `json:"type"`
	Value     string           `json:"value"`
	PrefixLen int              `json:"prefix_len,omitempty"`
}

// String returns the textual representation of the mechanism.
func (m SPFMechanism) String() string {
	q := string(m.Qualifier)
	if q == "+" {
		q = "" // "+" is the default and typically omitted
	}
	if m.Value == "" {
		return q + string(m.Type)
	}
	return q + string(m.Type) + ":" + m.Value
}

// SPFInclude represents a resolved include in an SPF record chain.
type SPFInclude struct {
	Domain  string `json:"domain"`
	Record  string `json:"record,omitempty"`
	Depth   int    `json:"depth"`
	Lookups int    `json:"lookups"`
	Error   string `json:"error,omitempty"`
}

// SPFResult contains the full analysis of a domain's SPF record.
type SPFResult struct {
	Domain       string         `json:"domain"`
	Record       string         `json:"record"`
	Version      string         `json:"version"`
	Mechanisms   []SPFMechanism `json:"mechanisms"`
	AllMechanism *SPFMechanism  `json:"all_mechanism,omitempty"`
	Redirect     string         `json:"redirect,omitempty"`
	Explanation  string         `json:"explanation_domain,omitempty"`
	DNSLookups   int            `json:"dns_lookups"`
	MaxLookups   int            `json:"max_lookups"`
	Includes     []SPFInclude   `json:"includes,omitempty"`
	Findings     []Finding      `json:"findings"`
	Score        Score          `json:"score"`
	Metadata     CheckMetadata  `json:"metadata"`
	Valid        bool           `json:"valid"`
}

// --------------------------------------------------------------------------
// DKIM Types
// --------------------------------------------------------------------------

// DKIMResult contains the full analysis of a DKIM selector record.
type DKIMResult struct {
	Domain    string        `json:"domain"`
	Selector  string        `json:"selector"`
	Record    string        `json:"record"`
	Version   string        `json:"version"`
	KeyType   string        `json:"key_type"`
	KeyLength int           `json:"key_length"`
	PublicKey string        `json:"public_key"`
	HashAlgos []string      `json:"hash_algorithms,omitempty"`
	Flags     []string      `json:"flags,omitempty"`
	Notes     string        `json:"notes,omitempty"`
	Services  []string      `json:"services,omitempty"`
	Testing   bool          `json:"testing"`
	Revoked   bool          `json:"revoked"`
	Findings  []Finding     `json:"findings"`
	Score     Score         `json:"score"`
	Metadata  CheckMetadata `json:"metadata"`
	Valid     bool          `json:"valid"`
}

// --------------------------------------------------------------------------
// DMARC Types
// --------------------------------------------------------------------------

// DMARCPolicy represents the DMARC policy action.
type DMARCPolicy string

const (
	DMARCPolicyNone       DMARCPolicy = "none"
	DMARCPolicyQuarantine DMARCPolicy = "quarantine"
	DMARCPolicyReject     DMARCPolicy = "reject"
)

// DMARCAlignment represents the DMARC alignment mode.
type DMARCAlignment string

const (
	DMARCAlignmentStrict  DMARCAlignment = "s"
	DMARCAlignmentRelaxed DMARCAlignment = "r"
)

// DMARCResult contains the full analysis of a DMARC record.
type DMARCResult struct {
	Domain          string         `json:"domain"`
	Record          string         `json:"record"`
	Version         string         `json:"version"`
	Policy          DMARCPolicy    `json:"policy"`
	SubdomainPolicy DMARCPolicy    `json:"subdomain_policy"`
	Percentage      int            `json:"percentage"`
	DKIMAlignment   DMARCAlignment `json:"dkim_alignment"`
	SPFAlignment    DMARCAlignment `json:"spf_alignment"`
	AggregateURIs   []string       `json:"aggregate_uris,omitempty"`
	ForensicURIs    []string       `json:"forensic_uris,omitempty"`
	FailureOptions  string         `json:"failure_options,omitempty"`
	ReportInterval  int            `json:"report_interval"`
	Findings        []Finding      `json:"findings"`
	Score           Score          `json:"score"`
	Metadata        CheckMetadata  `json:"metadata"`
	Valid           bool           `json:"valid"`
}

// --------------------------------------------------------------------------
// BIMI, MTA-STS, TLS-RPT Types
// --------------------------------------------------------------------------

// BIMIResult contains the analysis of a BIMI record.
type BIMIResult struct {
	Domain    string        `json:"domain"`
	Selector  string        `json:"selector"`
	Record    string        `json:"record"`
	Version   string        `json:"version"`
	Location  string        `json:"location,omitempty"`
	Authority string        `json:"authority,omitempty"`
	Findings  []Finding     `json:"findings"`
	Metadata  CheckMetadata `json:"metadata"`
	Valid     bool          `json:"valid"`
}

// MTASTSResult contains the analysis of an MTA-STS policy.
type MTASTSResult struct {
	Domain     string        `json:"domain"`
	DNSRecord  string        `json:"dns_record"`
	PolicyID   string        `json:"policy_id,omitempty"`
	Mode       string        `json:"mode,omitempty"` // enforce, testing, none
	MaxAge     int           `json:"max_age,omitempty"`
	MXHosts    []string      `json:"mx_hosts,omitempty"`
	PolicyURL  string        `json:"policy_url,omitempty"`
	PolicyBody string        `json:"policy_body,omitempty"`
	Findings   []Finding     `json:"findings"`
	Metadata   CheckMetadata `json:"metadata"`
	Valid      bool          `json:"valid"`
}

// TLSRPTResult contains the analysis of a TLS-RPT record.
type TLSRPTResult struct {
	Domain   string        `json:"domain"`
	Record   string        `json:"record"`
	Version  string        `json:"version"`
	RUAs     []string      `json:"ruas,omitempty"`
	Findings []Finding     `json:"findings"`
	Metadata CheckMetadata `json:"metadata"`
	Valid    bool          `json:"valid"`
}

// --------------------------------------------------------------------------
// Authentication Composite
// --------------------------------------------------------------------------

// AuthenticationResult aggregates all email authentication check results.
type AuthenticationResult struct {
	SPF    *SPFResult    `json:"spf,omitempty"`
	DKIM   []DKIMResult  `json:"dkim,omitempty"`
	DMARC  *DMARCResult  `json:"dmarc,omitempty"`
	BIMI   *BIMIResult   `json:"bimi,omitempty"`
	MTASTS *MTASTSResult `json:"mta_sts,omitempty"`
	TLSRPT *TLSRPTResult `json:"tls_rpt,omitempty"`
}

// --------------------------------------------------------------------------
// Email Check Result
// --------------------------------------------------------------------------

// HomoglyphMatch describes a detected Unicode homoglyph in a domain.
type HomoglyphMatch struct {
	Original    string `json:"original"`
	Lookalike   string `json:"lookalike"`
	Script      string `json:"script"`
	Description string `json:"description"`
}

// SimilarDomain describes a domain that is visually or typographically
// similar to a well-known domain.
type SimilarDomain struct {
	Domain     string  `json:"domain"`
	Similarity float64 `json:"similarity"` // 0.0 to 1.0
	Type       string  `json:"type"`       // e.g., "typo", "homoglyph", "tld_swap"
}

// EmailCheckResult contains the complete analysis of an email address.
// A valid result does NOT indicate the mailbox exists or that messages
// will be delivered.
type EmailCheckResult struct {
	Email           string           `json:"email"`
	Valid           bool             `json:"valid"`
	SyntaxValid     bool             `json:"syntax_valid"`
	LocalPart       string           `json:"local_part"`
	Domain          string           `json:"domain"`
	NormalizedEmail string           `json:"normalized_email,omitempty"`
	DomainExists    bool             `json:"domain_exists"`
	HasMX           bool             `json:"has_mx"`
	MXRecords       []MXRecord       `json:"mx_records,omitempty"`
	HasAFallback    bool             `json:"has_a_fallback"`
	IsDisposable    bool             `json:"is_disposable"`
	IsRoleBased     bool             `json:"is_role_based"`
	IsFreeProvider  bool             `json:"is_free_provider"`
	HasPlusAddress  bool             `json:"has_plus_address"`
	PlusTag         string           `json:"plus_tag,omitempty"`
	IsCatchAll      *bool            `json:"is_catch_all,omitempty"`
	IsIDN           bool             `json:"is_idn"`
	ASCIIDomain     string           `json:"ascii_domain,omitempty"`
	Suspicious      bool             `json:"suspicious"`
	SuspiciousFlags []string         `json:"suspicious_flags,omitempty"`
	Homoglyphs      []HomoglyphMatch `json:"homoglyphs,omitempty"`
	SimilarDomains  []SimilarDomain  `json:"similar_domains,omitempty"`
	Findings        []Finding        `json:"findings"`
	Score           Score            `json:"score"`
	Metadata        CheckMetadata    `json:"metadata"`
}

// --------------------------------------------------------------------------
// Domain Check Result
// --------------------------------------------------------------------------

// RDAPInfo contains domain registration data obtained through RDAP.
type RDAPInfo struct {
	DomainName       string     `json:"domain_name"`
	RegistrarName    string     `json:"registrar_name,omitempty"`
	RegistrationDate *time.Time `json:"registration_date,omitempty"`
	ExpirationDate   *time.Time `json:"expiration_date,omitempty"`
	LastChanged      *time.Time `json:"last_changed,omitempty"`
	Status           []string   `json:"status,omitempty"`
	Nameservers      []string   `json:"nameservers,omitempty"`
	DomainAgeDays    int        `json:"domain_age_days,omitempty"`
	DNSSEC           bool       `json:"dnssec"`
}

// DomainCheckResult contains the complete analysis of a domain.
type DomainCheckResult struct {
	Domain         string                `json:"domain"`
	Exists         bool                  `json:"exists"`
	DNS            DNSRecords            `json:"dns"`
	DNSSEC         bool                  `json:"dnssec"`
	Authentication *AuthenticationResult `json:"authentication,omitempty"`
	RDAP           *RDAPInfo             `json:"rdap,omitempty"`
	IsDisposable   bool                  `json:"is_disposable"`
	IsFreeProvider bool                  `json:"is_free_provider"`
	Findings       []Finding             `json:"findings"`
	Score          Score                 `json:"score"`
	Metadata       CheckMetadata         `json:"metadata"`
}

// --------------------------------------------------------------------------
// IP Check Result
// --------------------------------------------------------------------------

// ASNInfo contains Autonomous System Number information.
type ASNInfo struct {
	Number      uint32 `json:"number"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Country     string `json:"country,omitempty"`
	Network     string `json:"network,omitempty"`
}

// BlacklistResult represents the outcome of a single DNSBL lookup.
type BlacklistResult struct {
	Provider   string `json:"provider"`
	Listed     bool   `json:"listed"`
	ReturnCode string `json:"return_code,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Reference  string `json:"reference,omitempty"`
}

// IPClassification distinguishes observed IP risk tiers so a single DNSBL
// listing is not conflated with confirmed malicious activity.
type IPClassification string

const (
	IPClassClean              IPClassification = "clean"
	IPClassListed             IPClassification = "listed"
	IPClassSuspicious         IPClassification = "suspicious"
	IPClassConfirmedMalicious IPClassification = "confirmed_malicious"
)

// IPNetworkInfo holds network/ASN metadata retrieved via RDAP or similar registry sources.
type IPNetworkInfo struct {
	IP          string   `json:"ip"`
	ASN         *ASNInfo `json:"asn,omitempty"`
	NetworkCIDR string   `json:"network_cidr,omitempty"`
	Country     string   `json:"country,omitempty"`
	RIR         string   `json:"rir,omitempty"`
	Name        string   `json:"name,omitempty"`
}

// IPCheckResult contains the complete analysis of an IP address.
type IPCheckResult struct {
	IP             string            `json:"ip"`
	Version        int               `json:"version"` // 4 or 6
	Classification IPClassification  `json:"classification"`
	ReverseDNS     []string          `json:"reverse_dns,omitempty"`
	FCrDNS         bool              `json:"fcrdns"`
	ASN            *ASNInfo          `json:"asn,omitempty"`
	Network        *IPNetworkInfo    `json:"network,omitempty"`
	Blacklists     []BlacklistResult `json:"blacklists,omitempty"`
	BlacklistCount int               `json:"blacklist_count"`
	TotalChecked   int               `json:"total_checked"`
	Reputation     *ReputationResult `json:"reputation,omitempty"`
	Findings       []Finding         `json:"findings"`
	Score          Score             `json:"score"`
	Metadata       CheckMetadata     `json:"metadata"`
}

// --------------------------------------------------------------------------
// MX Check Result
// --------------------------------------------------------------------------

// MXResult contains the analysis of a domain's MX records.
type MXResult struct {
	Domain      string        `json:"domain"`
	Records     []MXRecord    `json:"records"`
	HasMX       bool          `json:"has_mx"`
	HasFallback bool          `json:"has_fallback"`
	Findings    []Finding     `json:"findings"`
	Metadata    CheckMetadata `json:"metadata"`
}

// --------------------------------------------------------------------------
// Reputation
// --------------------------------------------------------------------------

// ProviderResult contains the outcome from a single intelligence provider.
type ProviderResult struct {
	Provider  string          `json:"provider"`
	Available bool            `json:"available"`
	Findings  []Finding       `json:"findings,omitempty"`
	RawData   json.RawMessage `json:"raw_data,omitempty"`
	FetchedAt time.Time       `json:"fetched_at"`
	Cached    bool            `json:"cached"`
	Error     string          `json:"error,omitempty"`
}

// ReputationResult contains the aggregated reputation for a target.
type ReputationResult struct {
	Target    string           `json:"target"`
	Score     Score            `json:"score"`
	Findings  []Finding        `json:"findings"`
	Providers []ProviderResult `json:"providers"`
	Metadata  CheckMetadata    `json:"metadata"`
}

// --------------------------------------------------------------------------
// Domain Analysis (comprehensive)
// --------------------------------------------------------------------------

// DomainAnalysis is the full intelligence report for a domain. It combines
// domain checks, authentication analysis, and reputation data.
type DomainAnalysis struct {
	Domain         string                  `json:"domain"`
	DNS            DNSRecords              `json:"dns"`
	DNSSEC         bool                    `json:"dnssec"`
	Authentication *AuthenticationResult   `json:"authentication,omitempty"`
	RDAP           *RDAPInfo               `json:"rdap,omitempty"`
	Reputation     *ReputationResult       `json:"reputation,omitempty"`
	IsDisposable   bool                    `json:"is_disposable"`
	IsFreeProvider bool                    `json:"is_free_provider"`
	Findings       []Finding               `json:"findings"`
	Score          Score                   `json:"score"`
	CategoryScores map[ScoreCategory]Score `json:"category_scores,omitempty"`
	Metadata       CheckMetadata           `json:"metadata"`
}

// DNSBLConfig describes a DNS-based blacklist zone to query for IP checks.
type DNSBLConfig struct {
	Name      string `json:"name"`
	Zone      string `json:"zone"`
	Reference string `json:"reference,omitempty"`
}

// ScoringWeights configures category weights when calculating an overall score.
type ScoringWeights struct {
	EmailQuality       float64 `json:"email_quality" yaml:"email_quality"`
	DomainSecurity     float64 `json:"domain_security" yaml:"domain_security"`
	IPReputation       float64 `json:"ip_reputation" yaml:"ip_reputation"`
	Authentication     float64 `json:"authentication" yaml:"authentication"`
	ThreatIntelligence float64 `json:"threat_intelligence" yaml:"threat_intelligence"`
}

// ScoreDelta captures the historical difference between two scores.
type ScoreDelta struct {
	Category        ScoreCategory `json:"category"`
	Current         float64       `json:"current"`
	Previous        float64       `json:"previous"`
	Delta           float64       `json:"delta"`
	Direction       string        `json:"direction"` // improved, degraded, unchanged
	ConfidenceDelta float64       `json:"confidence_delta"`
}

// EmailAnalysis is the full intelligence report for an email address.
type EmailAnalysis struct {
	EmailCheckResult
	DomainAnalysis *DomainAnalysis `json:"domain_analysis,omitempty"`
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// IPVersion returns 4 or 6 for the given IP, or 0 if invalid.
func IPVersion(ip string) int {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return 0
	}
	if parsed.To4() != nil {
		return 4
	}
	return 6
}

// FormatDuration returns a human-readable duration string.
func FormatDuration(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d < time.Second {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}
