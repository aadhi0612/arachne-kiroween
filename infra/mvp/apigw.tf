# HTTP API (not REST: ~70% cheaper, simpler) with one Lambda proxy route. CloudFront is its only intended client.
#
# NO API GATEWAY CUSTOM DOMAIN, deliberately: the apex var.domain_name must resolve to CloudFront (the one hostname
# that lets the __Host- session cookie span the Amplify UI and this API), and a name can alias only one target.
# CloudFront consumes the ACM cert instead and reaches this API on its execute-api hostname. That hostname stays
# reachable from the internet, so the Lambda refuses any request without CloudFront's secret x-origin-verify header
# (lambda_entry.Router; secret in secrets.tf).
resource "aws_apigatewayv2_api" "http" {
  name          = "${local.p}-http"
  protocol_type = "HTTP"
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
