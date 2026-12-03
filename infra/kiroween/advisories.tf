# The synced advisory feed: a private S3 bucket holding the OSV + CISA KEV + EPSS + CISA news shards (refreshed every 6 hours) and manifest.json.
#   writer  the worker Lambda, unit advisory_sync (rate(6 hours), worker.tf): puts versions/<version>/... then manifest.json LAST
#   reader  the API Lambda: VulnStore reads manifest.json every ADVISORY_REFRESH_SECONDS and the shards when its version changes
# Without this the deployed app only knows the advisories bundled in the image. No redeploy is needed to update it.
# Shards are not versioned objects (bucket versioning off): a sync writes NEW keys under a new version prefix, and each
# version prefix is self-contained (unchanged/failed sources are copied forward), so expiring objects older than 14 days
# only removes superseded versions. The manifest is overwritten in place and always names the newest complete version.

locals {
  advisory_bucket = "${local.p}-${var.account_id}-advisories"
}

resource "aws_s3_bucket" "advisories" {
  bucket = local.advisory_bucket
}

resource "aws_s3_bucket_public_access_block" "advisories" {
  bucket                  = aws_s3_bucket.advisories.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "advisories" {
  bucket = aws_s3_bucket.advisories.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "advisories" {
  bucket = aws_s3_bucket.advisories.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" } # public data; SSE-S3 needs no key grants
  }
}

# Versioning is never enabled on this bucket: a bucket that has never had it carries no versioning configuration, so the
# lifecycle rule below expires objects outright (no noncurrent versions to leak cost).

resource "aws_s3_bucket_lifecycle_configuration" "advisories" {
  bucket = aws_s3_bucket.advisories.id
  rule {
    id     = "expire-old-shard-versions"
    status = "Enabled"
    filter { prefix = "versions/" }
    expiration { days = 14 }
    abort_incomplete_multipart_upload { days_after_initiation = 2 }
  }
}

data "aws_iam_policy_document" "advisories_tls" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.advisories.arn, "${aws_s3_bucket.advisories.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "advisories" {
  bucket     = aws_s3_bucket.advisories.id
  policy     = data.aws_iam_policy_document.advisories_tls.json
  depends_on = [aws_s3_bucket_public_access_block.advisories]
}

# Worker (writer): put/get/list on this bucket only. No delete: expiry is the lifecycle rule's job.
data "aws_iam_policy_document" "advisories_write" {
  statement {
    sid       = "AdvisoryFeedWrite"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${aws_s3_bucket.advisories.arn}/*"]
  }
  statement {
    sid       = "AdvisoryFeedList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.advisories.arn]
  }
}

resource "aws_iam_role_policy" "dispatcher_advisories" {
  name   = "advisory-feed-write"
  role   = aws_iam_role.dispatcher.id
  policy = data.aws_iam_policy_document.advisories_write.json
}

# API (reader): get/list only.
data "aws_iam_policy_document" "advisories_read" {
  statement {
    sid       = "AdvisoryFeedRead"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.advisories.arn}/*"]
  }
  statement {
    sid       = "AdvisoryFeedList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.advisories.arn]
  }
}

resource "aws_iam_role_policy" "api_advisories" {
  name   = "advisory-feed-read"
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.advisories_read.json
}
