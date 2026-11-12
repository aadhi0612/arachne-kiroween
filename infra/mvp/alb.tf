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

# Self-signed cert imported into ACM unless a real certificate_arn is given. Browsers will warn: DEMO ONLY.
resource "tls_private_key" "selfsigned" {
  count     = var.certificate_arn == "" ? 1 : 0
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "selfsigned" {
  count                 = var.certificate_arn == "" ? 1 : 0
  private_key_pem       = tls_private_key.selfsigned[0].private_key_pem
  dns_names             = [aws_lb.api.dns_name]
  validity_period_hours = 24 * 90
  allowed_uses          = ["key_encipherment", "digital_signature", "server_auth"]
  subject { common_name = "${local.p}-selfsigned" }
}

resource "aws_acm_certificate" "selfsigned" {
  count            = var.certificate_arn == "" ? 1 : 0
  private_key      = tls_private_key.selfsigned[0].private_key_pem
  certificate_body = tls_self_signed_cert.selfsigned[0].cert_pem
  lifecycle { create_before_destroy = true }
}

locals {
  cert_arn   = var.certificate_arn != "" ? var.certificate_arn : aws_acm_certificate.selfsigned[0].arn
  public_url = var.public_url != "" ? var.public_url : "https://${aws_lb.api.dns_name}"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = local.cert_arn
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
