package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	scanner, err := mailsentinel.New(
		mailsentinel.WithTimeout(10*time.Second),
		mailsentinel.WithDNSResolver("1.1.1.1:53"),
	)
	if err != nil {
		log.Fatalf("initialize scanner: %v", err)
	}
	defer func() { _ = scanner.Close() }()

	emailRes, err := scanner.CheckEmail(ctx, "hello@example.com")
	if err != nil {
		log.Fatalf("check email: %v", err)
	}
	fmt.Printf("Email: %s | Valid: %v | HasMX: %v | Score: %.0f/100\n",
		emailRes.Email, emailRes.Valid, emailRes.HasMX, emailRes.Score.Value)

	domainRes, err := scanner.AnalyzeDomain(ctx, "example.com")
	if err != nil {
		log.Fatalf("analyze domain: %v", err)
	}
	fmt.Printf("Domain: %s | DNSSEC: %v | Score: %.0f/100 | Findings: %d\n",
		domainRes.Domain, domainRes.DNSSEC, domainRes.Score.Value, len(domainRes.Findings))
}
