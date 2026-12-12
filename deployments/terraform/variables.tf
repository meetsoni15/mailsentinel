variable "kubeconfig_path" {
  description = "Path to kubeconfig file."
  type        = string
  default     = "~/.kube/config"
}

variable "namespace" {
  description = "Kubernetes namespace for MailSentinel."
  type        = string
  default     = "mailsentinel"
}

variable "image" {
  description = "Container image tag for MailSentinel API and Worker."
  type        = string
  default     = "ghcr.io/meetsoni15/mailsentinel:latest"
}

variable "replicas" {
  description = "Number of MailSentinel API replicas."
  type        = number
  default     = 2
}

variable "database_dsn" {
  description = "PostgreSQL connection DSN."
  type        = string
  sensitive   = true
}

variable "redis_addr" {
  description = "Redis host:port address."
  type        = string
  default     = "mailsentinel-redis:6379"
}

variable "jwt_secret" {
  description = "JWT signing secret (minimum 32 characters)."
  type        = string
  sensitive   = true
}

variable "hmac_secret" {
  description = "HMAC secret for privacy email hashing (minimum 32 characters)."
  type        = string
  sensitive   = true
}

variable "dns_resolver" {
  description = "Upstream DNS resolver address."
  type        = string
  default     = "1.1.1.1:53"
}
