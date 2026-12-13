// Package dmarc implements RFC 7489 DMARC aggregate report XML parsing and
// alignment diagnostics with strict XXE and size protections.
package dmarc

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"
)

const maxXMLBytes = 5 << 20 // 5 MiB

type AggregateReport struct {
	Reporter        string         `json:"reporter"`
	ReportID        string         `json:"report_id"`
	DateBegin       time.Time      `json:"date_begin"`
	DateEnd         time.Time      `json:"date_end"`
	Domain          string         `json:"domain"`
	Policy          string         `json:"policy"`
	SubdomainPolicy string         `json:"subdomain_policy"`
	Percentage      int            `json:"percentage"`
	TotalMessages   int            `json:"total_messages"`
	PassedCount     int            `json:"passed_count"`
	FailedCount     int            `json:"failed_count"`
	Senders         []SenderRecord `json:"senders"`
	Recommendations []string       `json:"recommendations"`
}

type SenderRecord struct {
	SourceIP    string `json:"source_ip"`
	Count       int    `json:"count"`
	Disposition string `json:"disposition"`
	DKIMResult  string `json:"dkim_result"`
	SPFResult   string `json:"spf_result"`
	HeaderFrom  string `json:"header_from"`
	Aligned     bool   `json:"aligned"`
}

type xmlFeedback struct {
	XMLName        xml.Name `xml:"feedback"`
	ReportMetadata struct {
		OrgName   string `xml:"org_name"`
		ReportID  string `xml:"report_id"`
		DateRange struct {
			Begin int64 `xml:"begin"`
			End   int64 `xml:"end"`
		} `xml:"date_range"`
	} `xml:"report_metadata"`
	PolicyPublished struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		Pct    int    `xml:"pct"`
	} `xml:"policy_published"`
	Records []struct {
		Row struct {
			SourceIP        string `xml:"source_ip"`
			Count           int    `xml:"count"`
			PolicyEvaluated struct {
				Disposition string `xml:"disposition"`
				DKIM        string `xml:"dkim"`
				SPF         string `xml:"spf"`
			} `xml:"policy_evaluated"`
		} `xml:"row"`
		Identifiers struct {
			HeaderFrom string `xml:"header_from"`
		} `xml:"identifiers"`
	} `xml:"record"`
}

// ParseAggregateReport safely parses raw XML or gzipped XML DMARC aggregate reports.
func ParseAggregateReport(data []byte) (*AggregateReport, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("dmarc report is empty")
	}

	var reader io.Reader = bytes.NewReader(data)
	// Detect gzip magic bytes (0x1f, 0x8b)
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("open gzip dmarc report: %w", err)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}

	limited := io.LimitReader(reader, maxXMLBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read dmarc report: %w", err)
	}
	if len(raw) > maxXMLBytes {
		return nil, fmt.Errorf("dmarc report exceeds %d bytes limit", maxXMLBytes)
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	// Disable XML external entity expansion (XXE mitigation).
	dec.Entity = map[string]string{}

	var fb xmlFeedback
	if err := dec.Decode(&fb); err != nil {
		return nil, fmt.Errorf("parse dmarc xml: %w", err)
	}

	rep := &AggregateReport{
		Reporter:        strings.TrimSpace(fb.ReportMetadata.OrgName),
		ReportID:        strings.TrimSpace(fb.ReportMetadata.ReportID),
		DateBegin:       time.Unix(fb.ReportMetadata.DateRange.Begin, 0).UTC(),
		DateEnd:         time.Unix(fb.ReportMetadata.DateRange.End, 0).UTC(),
		Domain:          strings.ToLower(strings.TrimSpace(fb.PolicyPublished.Domain)),
		Policy:          strings.ToLower(strings.TrimSpace(fb.PolicyPublished.P)),
		SubdomainPolicy: strings.ToLower(strings.TrimSpace(fb.PolicyPublished.SP)),
		Percentage:      fb.PolicyPublished.Pct,
	}

	unauthIPs := 0
	for _, r := range fb.Records {
		dkimRes := strings.ToLower(strings.TrimSpace(r.Row.PolicyEvaluated.DKIM))
		spfRes := strings.ToLower(strings.TrimSpace(r.Row.PolicyEvaluated.SPF))
		aligned := dkimRes == "pass" || spfRes == "pass"

		sr := SenderRecord{
			SourceIP:    strings.TrimSpace(r.Row.SourceIP),
			Count:       r.Row.Count,
			Disposition: strings.ToLower(strings.TrimSpace(r.Row.PolicyEvaluated.Disposition)),
			DKIMResult:  dkimRes,
			SPFResult:   spfRes,
			HeaderFrom:  strings.ToLower(strings.TrimSpace(r.Identifiers.HeaderFrom)),
			Aligned:     aligned,
		}
		rep.Senders = append(rep.Senders, sr)
		rep.TotalMessages += r.Row.Count
		if aligned {
			rep.PassedCount += r.Row.Count
		} else {
			rep.FailedCount += r.Row.Count
			unauthIPs++
		}
	}

	if rep.FailedCount > 0 {
		rep.Recommendations = append(rep.Recommendations,
			fmt.Sprintf("%d messages from %d source IP(s) failed DMARC alignment; verify whether these are legitimate third-party senders missing SPF/DKIM or unauthorized spoofing attempts.", rep.FailedCount, unauthIPs))
	}
	if rep.Policy == "none" && rep.FailedCount == 0 && rep.TotalMessages > 0 {
		rep.Recommendations = append(rep.Recommendations,
			"100% of observed volume passed DMARC alignment under p=none; consider advancing policy to p=quarantine.")
	}

	return rep, nil
}
