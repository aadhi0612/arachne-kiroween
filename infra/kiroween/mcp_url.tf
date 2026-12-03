# /mcp bypasses API Gateway, whose HTTP APIs cut every request off at 30s: CloudFront calls the API Lambda's function URL
# and waits up to 120s (the Lambda's own timeout). The URL is public (OAC signing cannot cover a client's POST body), so
# its protection is the same as the API Gateway origin's: remediation.lambda_entry.Router answers 403 to any request
# without CloudFront's secret x-origin-verify header, before either app sees it; MCP then requires its bearer token.
resource "aws_lambda_function_url" "mcp" {
  function_name      = aws_lambda_function.api.function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "mcp_url" {
  statement_id           = "mcp-function-url"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.api.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

# new function URLs also need InvokeFunction, limited to calls that arrive through the URL
resource "aws_lambda_permission" "mcp_url_invoke" {
  statement_id             = "mcp-function-url-invoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.api.function_name
  principal                = "*"
  invoked_via_function_url = true
}

# a function URL rejects a foreign Host header, so every viewer header but that one is forwarded
data "aws_cloudfront_origin_request_policy" "all_viewer_except_host" {
  name = "Managed-AllViewerExceptHostHeader"
}
