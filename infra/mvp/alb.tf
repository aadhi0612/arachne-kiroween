# One hostname for everything (https://<domain_name>): the API container serves the public page (/), the signed-in app
# (/app, /static/*), /auth/* and /api/*; the MCP container serves /mcp. Same origin => the __Host-sid session cookie
# and x-csrf-token work across UI, API and MCP with no CORS. CloudFront/S3 were dropped: nothing static lives outside
# the API image.
# ALB (not API Gateway): the API is a long-running uvicorn container on Fargate; ALB targets it natively, supports
# long requests and cookie-based browser sessions, and avoids a VPC link + NLB. Fixed cost ~$16/mo.
resource "aws_lb" "api" {
  name                       = "${local.p}-api"
  load_balancer_type         = "application"
  internal                   = false
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.public[*].id
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "api" {
  name        = "${local.p}-api"
  port        = 8000
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/healthz" # not /readyz: that pings the DB and would keep Aurora awake / fail while it resumes
    matcher = "200"
  }
  deregistration_delay = 30
}

resource "aws_lb_target_group" "mcp" {
  name        = "${local.p}-mcp"
  port        = 8000
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/healthz"
    matcher = "200"
  }
  deregistration_delay = 30
}

locals {
  public_url = "https://${var.domain_name}"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate_validation.site.certificate_arn # waits for ISSUED (see dns.tf)
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.api.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

# POST /mcp -> MCP service (exact path plus subpaths). Everything else -> API (listener default).
resource "aws_lb_listener_rule" "mcp" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10
  condition {
    path_pattern { values = ["/mcp", "/mcp/*"] }
  }
  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.mcp.arn
  }
}

# Prometheus /metrics is unauthenticated in both apps: never expose it publicly.
resource "aws_lb_listener_rule" "block_metrics" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 1
  condition {
    path_pattern { values = ["/metrics", "/metrics/*"] }
  }
  action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "not found"
      status_code  = "404"
    }
  }
}
