package dmarc

import (
	"bytes"
	"compress/gzip"
	"testing"
)

const sampleDMARCXML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>Example Mail</org_name>
    <report_id>rep-12345</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <p>quarantine</p>
    <sp>reject</sp>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>42</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
  </record>
  <record>
    <row>
      <source_ip>198.51.100.99</source_ip>
      <count>5</count>
      <policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
  </record>
</feedback>`

func TestParseAggregateReport_XMLAndGzip(t *testing.T) {
	rep, err := ParseAggregateReport([]byte(sampleDMARCXML))
	if err != nil {
		t.Fatalf("ParseAggregateReport XML failed: %v", err)
	}
	if rep.Domain != "example.com" || rep.TotalMessages != 47 || rep.PassedCount != 42 || rep.FailedCount != 5 {
		t.Errorf("unexpected report stats: %+v", rep)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte(sampleDMARCXML))
	_ = gz.Close()

	repGz, err := ParseAggregateReport(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseAggregateReport Gzip failed: %v", err)
	}
	if repGz.ReportID != "rep-12345" || len(repGz.Senders) != 2 {
		t.Errorf("unexpected gzip report: %+v", repGz)
	}
}

func FuzzParseAggregateReport(f *testing.F) {
	f.Add([]byte(sampleDMARCXML))
	f.Add([]byte("<feedback></feedback>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseAggregateReport(data)
	})
}
