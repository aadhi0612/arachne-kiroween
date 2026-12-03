# ONE hostname (var.domain_name) for the UI, the API and MCP, so the __Host-sid / __Host-oidc cookies (origin-bound by
# spec) and the UI's same-origin relative fetches work: CloudFront routes the app's route prefixes to API Gateway and
# everything else to the Amplify-hosted static UI.
#
# API behaviours: CachingDisabled + AllViewer = nothing cached, every method, and all viewer headers, cookies and
# query strings forwarded (Authorization included, per the CloudFront docs on forwarding it) INCLUDING Host: the API
# origin is API Gateway's regional custom domain named var.domain_name (apigw.tf), and CloudFront uses the forwarded
# Host for the origin SNI and cert match, so Host must be the apex for API Gateway to route it to the API mapping. A viewer-request CloudFront Function overwrites
# x-viewer-ip with the connecting address (the client cannot choose it): the IP the app's per-IP limiters use.
# The origin gets the secret x-origin-verify header the Lambda requires.
# Amplify: CachingDisabled (Amplify's own CDN caches; no stale UI after a deploy) and NO origin request policy, so
# the Host is the Amplify branch domain, which is what Amplify routes on.

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_origin_request_policy" "all_viewer" {
  name = "Managed-AllViewer"
}

locals {
  api_origin_id     = "api"
  amplify_origin_id = "amplify-ui"
  # Amplify's per-branch host: "<branch with / as ->.<app default domain>"
  amplify_branch_host = "${replace(aws_amplify_branch.ui.branch_name, "/", "-")}.${aws_amplify_app.ui.default_domain}"
  # Route prefixes served by the Lambda (api/app.py, auth/usage/billing/token routers, MCP). "/app" is the signed-in
  # shell: served by FastAPI so its session gate (redirect to /auth/login) applies. "/metrics" is deliberately NOT
  # routed (internal Prometheus text; it falls through to Amplify -> 404).
  api_paths = ["/api/*", "/auth/*", "/v1/*", "/webhooks/*", "/.well-known/*", "/app", "/healthz",
  "/readyz"]
}

# $0.10 per million invocations (2M/month free). Overwrites any client-sent x-viewer-ip.
resource "aws_cloudfront_function" "viewer_ip" {
  name    = "${local.p}-viewer-ip"
  runtime = "cloudfront-js-2.0"
  comment = "x-viewer-ip = connecting viewer address (read by remediation.lambda_entry.Router)"
  publish = true
  code    = <<-JS
    function handler(event) {
      event.request.headers['x-viewer-ip'] = { value: event.viewer.ip };
      return event.request;
    }
  JS
}

# JS/CSS are referenced as ?v=<content hash> (scripts/web_build.py), so they can be compressed, cached at the edge and
# kept by the browser for a year. HTML and unstamped files stay on the default (uncached) behaviour.
resource "aws_cloudfront_cache_policy" "stamped" {
  name        = "${local.p}-stamped-assets"
  min_ttl     = 0
  default_ttl = 86400
  max_ttl     = 31536000
  parameters_in_cache_key_and_forwarded_to_origin {
    enable_accept_encoding_brotli = true
    enable_accept_encoding_gzip   = true
    cookies_config { cookie_behavior = "none" }
    headers_config { header_behavior = "none" }
    query_strings_config {
      query_string_behavior = "whitelist"
      query_strings { items = ["v"] }
    }
  }
}

resource "aws_cloudfront_response_headers_policy" "stamped" {
  name = "${local.p}-stamped-assets"
  custom_headers_config {
    items {
      header   = "Cache-Control"
      value    = "public, max-age=31536000, immutable"
      override = true
    }
  }
}

resource "aws_cloudfront_distribution" "site" {
  enabled         = true
  is_ipv6_enabled = true
  http_version    = "http2and3"
  price_class     = "PriceClass_100" # NA + EU edges only: cheapest
  aliases         = [var.domain_name]
  comment         = "${local.p}: Amplify UI + API Gateway (API/MCP) on one hostname"

  origin {
    origin_id   = local.amplify_origin_id
    domain_name = local.amplify_branch_host
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  origin {
    origin_id = local.api_origin_id
    # Regional custom domain target (d-xxxx.execute-api...): the default execute-api endpoint is disabled (apigw.tf).
    domain_name = aws_apigatewayv2_domain_name.origin.domain_name_configuration[0].target_domain_name
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
      origin_read_timeout    = 30
    }
    custom_header {
      name  = "x-origin-verify"
      value = random_password.origin_verify.result
    }
  }

  origin {
    origin_id   = "mcp-function-url"
    domain_name = trimsuffix(trimprefix(aws_lambda_function_url.mcp.function_url, "https://"), "/")
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
      origin_read_timeout    = 120
    }
    custom_header {
      name  = "x-origin-verify"
      value = random_password.origin_verify.result
    }
  }

  default_cache_behavior {
    target_origin_id       = local.amplify_origin_id
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD", "OPTIONS"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = data.aws_cloudfront_cache_policy.disabled.id
    compress               = true
  }

  dynamic "ordered_cache_behavior" {
    for_each = local.api_paths
    content {
      path_pattern             = ordered_cache_behavior.value
      target_origin_id         = local.api_origin_id
      viewer_protocol_policy   = "redirect-to-https"
      allowed_methods          = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
      cached_methods           = ["GET", "HEAD"]
      cache_policy_id          = data.aws_cloudfront_cache_policy.disabled.id
      origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
      compress                 = true
      function_association {
        event_type   = "viewer-request"
        function_arn = aws_cloudfront_function.viewer_ip.arn
      }
    }
  }

  dynamic "ordered_cache_behavior" {
    for_each = ["/mcp", "/mcp/*"]
    content {
      path_pattern             = ordered_cache_behavior.value
      target_origin_id         = "mcp-function-url"
      viewer_protocol_policy   = "redirect-to-https"
      allowed_methods          = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
      cached_methods           = ["GET", "HEAD"]
      cache_policy_id          = data.aws_cloudfront_cache_policy.disabled.id
      origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer_except_host.id
      compress                 = true
      function_association {
        event_type   = "viewer-request"
        function_arn = aws_cloudfront_function.viewer_ip.arn
      }
    }
  }

  dynamic "ordered_cache_behavior" {
    for_each = ["/static/*.js", "/static/*.css", "/docs/assets/*.js", "/docs/assets/*.css"]
    content {
      path_pattern               = ordered_cache_behavior.value
      target_origin_id           = local.amplify_origin_id
      viewer_protocol_policy     = "redirect-to-https"
      allowed_methods            = ["GET", "HEAD", "OPTIONS"]
      cached_methods             = ["GET", "HEAD"]
      cache_policy_id            = aws_cloudfront_cache_policy.stamped.id
      response_headers_policy_id = aws_cloudfront_response_headers_policy.stamped.id
      compress                   = true
    }
  }

  restrictions {
    geo_restriction { restriction_type = "none" }
  }

  # CloudFront only accepts us-east-1 certs: var.region is us-east-1, so the existing site cert is used as is.
  lifecycle {
    precondition {
      condition     = var.region == "us-east-1"
      error_message = "CloudFront needs the ACM cert in us-east-1; with another region add a us-east-1 provider + cert."
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.site.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
