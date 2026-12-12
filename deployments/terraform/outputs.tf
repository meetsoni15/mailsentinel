output "namespace" {
  description = "Deployed Kubernetes namespace."
  value       = kubernetes_namespace.mailsentinel.metadata[0].name
}

output "api_service_name" {
  description = "Internal Kubernetes Service name for the MailSentinel API."
  value       = kubernetes_service.api.metadata[0].name
}
