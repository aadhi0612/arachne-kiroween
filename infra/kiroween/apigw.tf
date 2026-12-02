# HTTP API (not REST: ~70% cheaper, simpler) with one Lambda proxy route. CloudFront is its only intended client.
#
# The default execute-api endpoint is DISABLED: anything that reached it (even with no origin secret) would invoke the
# Lambda and spend the shared stage throttle, letting an unauthenticated caller 429 real users. Instead the API is
# served on a REGIONAL custom domain named var.domain_name (the apex), with the existing apex ACM cert (dns.tf; us-east-1
# = var.region, so the one cert serves both CloudFront and this regional domain). No DNS record points at it: the
# apex aliases CloudFront, and CloudFront's API origin dials the regional target (d-xxxx.execute-api...) directly,
# forwarding the viewer Host (= the apex) so the SNI/Host matches this domain name and its cert (cloudfront.tf).
# Residual: the regional target is still an internet endpoint; someone who learns the d-xxxx host and sends
# SNI/Host = apex reaches API Gateway. It is unpublished (no DNS record, no output), not network-blocked, so the
# Lambda still refuses any request without CloudFront's secret x-origin-verify header (lambda_entry.Router; secret
# in secrets.tf) as defense in depth.
resource "aws_apigatewayv2_api" "http" {
  name                         = "${local.p}-http"
  protocol_type                = "HTTP"
  disable_execute_api_endpoint = true
}

resource "aws_apigatewayv2_domain_name" "origin" {
  domain_name = var.domain_name
  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.site.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "origin" {
  api_id      = aws_apigatewayv2_api.http.id
  domain_name = aws_apigatewayv2_domain_name.origin.id
  stage       = aws_apigatewayv2_stage.default.id
}

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.http.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0" # what Mangum's HTTP API handler reads (cookies[] array, rawPath)
  timeout_milliseconds   = 30000
}

resource "aws_apigatewayv2_route" "default" {
  api_id    = aws_apigatewayv2_api.http.id
  route_key = "$default" # the app does its own routing (lambda_entry.Router)
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.http.id
  name        = "$default"
  auto_deploy = true

  # Cost/abuse ceiling for the whole API (requests/second across all clients); raise with real traffic.
  default_route_settings {
    throttling_burst_limit = var.api_throttle_burst
    throttling_rate_limit  = var.api_throttle_rate
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowHttpApiInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.http.execution_arn}/*" # this API only, any stage/route
}
