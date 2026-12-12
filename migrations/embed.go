// Package migrations embeds MailSentinel SQL schema migrations.
package migrations

import "embed"

// FS holds all up/down SQL migration files.
//
//go:embed *.sql
var FS embed.FS
