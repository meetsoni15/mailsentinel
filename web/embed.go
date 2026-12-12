// Package web embeds HTML templates and static assets for the MailSentinel Web UI.
package web

import "embed"

// FS holds all embedded templates and static files.
//
//go:embed templates static
var FS embed.FS
