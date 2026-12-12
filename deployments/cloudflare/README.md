# Cloudflare Deployment Guide

MailSentinel supports exposing the API server and Web UI behind Cloudflare without opening inbound origin firewall ports, using Cloudflare Zero Trust Tunnels (`cloudflared`), Terraform-managed DNS/TLS/WAF rules, and an optional Cloudflare Worker edge proxy.

## Option 1: Terraform + Cloudflare Tunnel (`cloudflared`)

1. Provision the tunnel, proxied DNS CNAME, strict TLS settings, and `/metrics` WAF shield:

   ```sh
   cd deployments/cloudflare/terraform
   export CLOUDFLARE_API_TOKEN="your-cloudflare-api-token"
   terraform init
   terraform apply \
     -var="account_id=YOUR_ACCOUNT_ID" \
     -var="zone_id=YOUR_ZONE_ID" \
     -var="hostname=mailsentinel.example.com" \
     -var="subdomain=mailsentinel"
   ```

2. Export the generated tunnel token and launch the Docker Compose stack with the `cloudflare` profile:

   ```sh
   export CLOUDFLARE_TUNNEL_TOKEN="$(terraform output -raw tunnel_token)"
   cd ../../..
   docker compose --profile cloudflare up -d
   ```

3. For Kubernetes deployments, store `tunnel_token` in a `mailsentinel-cloudflare` Secret and apply the tunnel Deployment:

   ```sh
   kubectl -n mailsentinel create secret generic mailsentinel-cloudflare \
     --from-literal=TUNNEL_TOKEN="$CLOUDFLARE_TUNNEL_TOKEN"
   kubectl apply -f deployments/cloudflare/kubernetes-cloudflared.yaml
   ```

## Option 2: Cloudflare Worker Edge Proxy

If you want lightweight edge header enforcement and `/metrics` blocking in front of an existing HTTPS origin:

```sh
cd deployments/cloudflare/worker
npx wrangler deploy
```

Set `ORIGIN_URL` in [wrangler.toml](worker/wrangler.toml) to your origin HTTPS URL or internal tunnel endpoint.
