output "tunnel_id" {
  description = "Cloudflare Tunnel UUID."
  value       = cloudflare_zero_trust_tunnel_cloudflared.mailsentinel.id
}

output "public_url" {
  description = "Public HTTPS URL for MailSentinel behind Cloudflare Edge."
  value       = "https://${var.hostname}"
}

output "tunnel_token" {
  description = "Cloudflare Tunnel runtime token (export as CLOUDFLARE_TUNNEL_TOKEN)."
  value       = cloudflare_zero_trust_tunnel_cloudflared.mailsentinel.tunnel_token
  sensitive   = true
}
