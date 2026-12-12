resource "random_id" "tunnel_secret" {
  byte_length = 35
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "mailsentinel" {
  account_id = var.account_id
  name       = "mailsentinel-${var.subdomain}"
  secret     = random_id.tunnel_secret.b64_std
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "mailsentinel" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.mailsentinel.id

  config {
    ingress_rule {
      hostname = var.hostname
      service  = var.origin_service_url
      origin_request {
        no_tls_verify   = true
        connect_timeout = "10s"
      }
    }

    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "mailsentinel" {
  zone_id = var.zone_id
  name    = var.subdomain
  content = "${cloudflare_zero_trust_tunnel_cloudflared.mailsentinel.id}.cfargotunnel.com"
  type    = "CNAME"
  proxied = true
  ttl     = 1
  comment = "MailSentinel Zero Trust Tunnel endpoint"
}

resource "cloudflare_zone_settings_override" "mailsentinel" {
  zone_id = var.zone_id
  settings {
    ssl                      = "strict"
    always_use_https         = "on"
    min_tls_version          = "1.2"
    tls_1_3                  = "on"
    automatic_https_rewrites = "on"
    security_header {
      enabled            = true
      preload            = true
      max_age            = 31536000
      include_subdomains = true
      nosniff            = true
    }
  }
}

resource "cloudflare_ruleset" "api_shield" {
  zone_id     = var.zone_id
  name        = "MailSentinel Edge Shield"
  description = "Protect /metrics from public edge exposure"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules {
    action      = "block"
    expression  = "(http.host eq \"${var.hostname}\" and starts_with(http.request.uri.path, \"/metrics\"))"
    description = "Block external access to Prometheus metrics endpoint"
    enabled     = true
  }
}
