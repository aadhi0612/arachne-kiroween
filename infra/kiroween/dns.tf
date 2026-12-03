# Existing public hosted zone for exactly var.domain_name (created out-of-band; NOT managed here). The registrar for
# the parent domain must delegate var.domain_name to this zone's NS records, or ACM validation never completes.
data "aws_route53_zone" "site" {
  zone_id = var.route53_zone_id
  lifecycle {
    postcondition {
      condition     = (trimsuffix(self.name, ".") == var.domain_name || endswith(var.domain_name, ".${trimsuffix(self.name, ".")}")) && !self.private_zone
      error_message = "route53_zone_id must be the public hosted zone for domain_name (or its parent zone)."
    }
  }
}

resource "aws_acm_certificate" "site" {
  domain_name       = var.domain_name
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "cert_validation" {
  for_each = {
    for o in aws_acm_certificate.site.domain_validation_options : o.domain_name => {
      name   = o.resource_record_name
      type   = o.resource_record_type
      record = o.resource_record_value
    }
  }
  zone_id         = data.aws_route53_zone.site.zone_id
  name            = each.value.name
  type            = each.value.type
  records         = [each.value.record]
  ttl             = 300
  allow_overwrite = true
}

# Blocks until ACM reports ISSUED. That only happens once the registrar delegation is live: run `dig NS <domain>`
# and see this zone's name servers BEFORE applying, or apply stalls here and then times out.
resource "aws_acm_certificate_validation" "site" {
  certificate_arn         = aws_acm_certificate.site.arn
  validation_record_fqdns = [for r in aws_route53_record.cert_validation : r.fqdn]
  timeouts { create = "45m" }
}

# The apex belongs to the CloudFront distribution (cloudfront.tf), which fronts both the Amplify UI and the API
# Gateway API/MCP on this one name; the ACM cert above is its viewer certificate.
resource "aws_route53_record" "apex" {
  for_each = toset(["A", "AAAA"])
  zone_id  = data.aws_route53_zone.site.zone_id
  name     = var.domain_name
  type     = each.key
  alias {
    name                   = aws_cloudfront_distribution.site.domain_name
    zone_id                = aws_cloudfront_distribution.site.hosted_zone_id
    evaluate_target_health = false
  }
}
