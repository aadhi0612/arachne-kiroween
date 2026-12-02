# The app's DynamoDB tables (REMEDIATION_STORE=dynamodb, ARACHNE_ENV=var.arachne_env -> arachne-<env>-<logical>).
# Shape comes from the generated tables.json (remediation.store.schema.export_terraform), so the code's schema and the
# deployed tables cannot drift. On-demand: $0 idle, pay per request.
locals {
  table_spec = jsondecode(file("${path.module}/../terraform/serverless/modules/data/tables.json")).tables
}

resource "aws_dynamodb_table" "app" {
  for_each = local.table_spec

  name         = "arachne-${var.arachne_env}-${each.key}"
  billing_mode = each.value.billing_mode
  hash_key     = each.value.hash_key
  range_key    = each.value.range_key

  dynamic "attribute" {
    for_each = each.value.attributes
    content {
      name = attribute.value.name
      type = attribute.value.type
    }
  }

  dynamic "global_secondary_index" {
    for_each = each.value.gsis
    content {
      name            = global_secondary_index.value.name
      hash_key        = global_secondary_index.value.hash_key
      range_key       = global_secondary_index.value.range_key
      projection_type = global_secondary_index.value.projection_type
    }
  }

  ttl {
    attribute_name = each.value.ttl_attribute
    enabled        = true
  }

  # Streams as the schema declares them (nothing consumes them yet; an unread stream costs nothing).
  stream_enabled   = each.value.stream_view_type != null
  stream_view_type = each.value.stream_view_type

  point_in_time_recovery { enabled = true } # accounts, ledger and audit live here; ~$0.20/GB-month
  deletion_protection_enabled = true        # flip to false before teardown
}
