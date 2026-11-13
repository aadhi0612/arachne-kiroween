# Existing public hosted zone for exactly var.domain_name (created out-of-band; NOT managed here). The registrar for
# the parent domain must delegate var.domain_name to this zone's NS records, or ACM validation never completes.
data "aws_route53_zone" "site" {
  zone_id = var.route53_zone_id
  lifecycle {
    postcondition {
      condition     = trimsuffix(self.name, ".") == var.domain_name && !self.private_zone
      error_message = "route53_zone_id must be the public hosted zone for domain_name."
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

# NO APEX RECORD (stub): the apex alias A -> ALB was removed with the ALB. arachne.withaadhi.com currently resolves to
# nothing. Once the new hosts exist, decide which one owns the apex (Amplify UI via aws_amplify_domain_association, or
# an API Gateway custom domain using this cert) and add the record here. The ACM cert above has no consumer until then.
