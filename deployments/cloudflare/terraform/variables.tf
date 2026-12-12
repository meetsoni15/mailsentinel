variable "account_id" {
  description = "Cloudflare Account ID."
  type        = string
}

variable "zone_id" {
  description = "Cloudflare Zone ID for the target domain."
  type        = string
}

variable "hostname" {
  description = "Public hostname to expose MailSentinel on (e.g. mailsentinel.example.com)."
  type        = string
}

variable "subdomain" {
  description = "DNS record name within the zone (e.g. mailsentinel)."
  type        = string
  default     = "mailsentinel"
}

variable "origin_service_url" {
  description = "Internal HTTP origin reachable by cloudflared (e.g. http://api:8080 for Docker Compose or http://mailsentinel-api.mailsentinel.svc.cluster.local:80 for Kubernetes)."
  type        = string
  default     = "http://api:8080"
}
