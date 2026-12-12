resource "kubernetes_namespace" "mailsentinel" {
  metadata {
    name = var.namespace
    labels = {
      "app.kubernetes.io/name"             = "mailsentinel"
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}

resource "kubernetes_secret" "app" {
  metadata {
    name      = "mailsentinel-secrets"
    namespace = kubernetes_namespace.mailsentinel.metadata[0].name
  }

  data = {
    MAILSENTINEL_DATABASE_DSN = var.database_dsn
    MAILSENTINEL_JWT_SECRET   = var.jwt_secret
    MAILSENTINEL_HMAC_SECRET  = var.hmac_secret
  }

  type = "Opaque"
}

resource "kubernetes_config_map" "app" {
  metadata {
    name      = "mailsentinel-config"
    namespace = kubernetes_namespace.mailsentinel.metadata[0].name
  }

  data = {
    MAILSENTINEL_ENV          = "production"
    MAILSENTINEL_HOST         = "0.0.0.0"
    MAILSENTINEL_PORT         = "8080"
    MAILSENTINEL_WORKER_ADDR  = ":8081"
    MAILSENTINEL_REDIS_ADDR   = var.redis_addr
    MAILSENTINEL_DNS_RESOLVER = var.dns_resolver
  }
}

resource "kubernetes_deployment" "api" {
  metadata {
    name      = "mailsentinel-api"
    namespace = kubernetes_namespace.mailsentinel.metadata[0].name
  }

  spec {
    replicas = var.replicas

    selector {
      match_labels = {
        app = "mailsentinel-api"
      }
    }

    template {
      metadata {
        labels = {
          app = "mailsentinel-api"
        }
      }

      spec {
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
        }

        container {
          name  = "api"
          image = var.image

          port {
            container_port = 8080
          }

          env_from {
            config_map_ref {
              name = kubernetes_config_map.app.metadata[0].name
            }
          }

          env_from {
            secret_ref {
              name = kubernetes_secret.app.metadata[0].name
            }
          }

          liveness_probe {
            http_get {
              path = "/api/v1/health"
              port = 8080
            }
            initial_delay_seconds = 10
            period_seconds        = 15
          }

          readiness_probe {
            http_get {
              path = "/api/v1/ready"
              port = 8080
            }
            initial_delay_seconds = 5
            period_seconds        = 10
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_service" "api" {
  metadata {
    name      = "mailsentinel-api"
    namespace = kubernetes_namespace.mailsentinel.metadata[0].name
  }

  spec {
    selector = {
      app = "mailsentinel-api"
    }

    port {
      port        = 80
      target_port = 8080
    }
  }
}

resource "kubernetes_deployment" "worker" {
  metadata {
    name      = "mailsentinel-worker"
    namespace = kubernetes_namespace.mailsentinel.metadata[0].name
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        app = "mailsentinel-worker"
      }
    }

    template {
      metadata {
        labels = {
          app = "mailsentinel-worker"
        }
      }

      spec {
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
        }

        container {
          name    = "worker"
          image   = var.image
          command = ["/usr/local/bin/mailsentinel-worker"]

          port {
            container_port = 8081
          }

          env_from {
            config_map_ref {
              name = kubernetes_config_map.app.metadata[0].name
            }
          }

          env_from {
            secret_ref {
              name = kubernetes_secret.app.metadata[0].name
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
      }
    }
  }
}
