package mailsentinel

import (
	"context"
	"net"
	"sync"
	"time"
)

type mockDNSResolver struct {
	mu     sync.RWMutex
	a      map[string][]string
	aaaa   map[string][]string
	mx     map[string][]*net.MX
	ns     map[string][]*net.NS
	txt    map[string][]string
	caa    map[string][]CAARecord
	soa    map[string]*SOARecord
	ptr    map[string][]string
	cname  map[string]string
	dnssec map[string]bool
	errs   map[string]error
}

func newMockDNSResolver() *mockDNSResolver {
	return &mockDNSResolver{
		a:      make(map[string][]string),
		aaaa:   make(map[string][]string),
		mx:     make(map[string][]*net.MX),
		ns:     make(map[string][]*net.NS),
		txt:    make(map[string][]string),
		caa:    make(map[string][]CAARecord),
		soa:    make(map[string]*SOARecord),
		ptr:    make(map[string][]string),
		cname:  make(map[string]string),
		dnssec: make(map[string]bool),
		errs:   make(map[string]error),
	}
}

func (m *mockDNSResolver) errFor(key string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err, ok := m.errs[key]; ok {
		return err
	}
	return nil
}

func (m *mockDNSResolver) LookupA(_ context.Context, domain string) ([]string, error) {
	if err := m.errFor("A:" + domain); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.a[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupAAAA(_ context.Context, domain string) ([]string, error) {
	if err := m.errFor("AAAA:" + domain); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.aaaa[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupMX(_ context.Context, domain string) ([]*net.MX, error) {
	if err := m.errFor("MX:" + domain); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.mx[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupNS(_ context.Context, domain string) ([]*net.NS, error) {
	if err := m.errFor("NS:" + domain); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.ns[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupTXT(_ context.Context, domain string) ([]string, error) {
	if err := m.errFor("TXT:" + domain); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.txt[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupCAA(_ context.Context, domain string) ([]CAARecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.caa[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupSOA(_ context.Context, domain string) (*SOARecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.soa[domain]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupPTR(_ context.Context, ip string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.ptr[ip]; ok {
		return v, nil
	}
	return nil, ErrNoRecord
}

func (m *mockDNSResolver) LookupCNAME(_ context.Context, domain string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.cname[domain]; ok {
		return v, nil
	}
	return "", ErrNoRecord
}

func (m *mockDNSResolver) HasDNSSEC(_ context.Context, domain string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dnssec[domain], nil
}

type mockCache struct {
	mu   sync.RWMutex
	data map[string][]byte
	gets int
	sets int
}

func newMockCache() *mockCache {
	return &mockCache{data: make(map[string][]byte)}
}

func (c *mockCache) Get(_ context.Context, key string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gets++
	v, ok := c.data[key]
	if !ok {
		return nil, ErrNoRecord
	}
	return v, nil
}

func (c *mockCache) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sets++
	c.data[key] = append([]byte(nil), value...)
	return nil
}

func (c *mockCache) Delete(_ context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
	return nil
}

type mockStorage struct {
	mu      sync.Mutex
	emails  []EmailCheckResult
	domains []DomainCheckResult
	ips     []IPCheckResult
}

func (s *mockStorage) StoreEmailCheck(_ context.Context, result *EmailCheckResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emails = append(s.emails, *result)
	return nil
}

func (s *mockStorage) StoreDomainCheck(_ context.Context, result *DomainCheckResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.domains = append(s.domains, *result)
	return nil
}

func (s *mockStorage) StoreIPCheck(_ context.Context, result *IPCheckResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ips = append(s.ips, *result)
	return nil
}

func (s *mockStorage) GetDomainHistory(_ context.Context, domain string, limit int) ([]DomainCheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []DomainCheckResult
	for _, d := range s.domains {
		if d.Domain == domain {
			out = append(out, d)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

type mockProvider struct {
	name      string
	available bool
	findings  []Finding
	err       error
}

func (p *mockProvider) Name() string { return p.name }
func (p *mockProvider) Available() bool {
	return p.available
}
func (p *mockProvider) RateLimit() RateLimit {
	return RateLimit{RequestsPerSecond: 10, BurstSize: 10}
}
func (p *mockProvider) CheckDomain(_ context.Context, _ string) ([]Finding, error) {
	return p.findings, p.err
}
func (p *mockProvider) CheckIP(_ context.Context, _ string) ([]Finding, error) {
	return p.findings, p.err
}
