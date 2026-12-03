############ Alert-only budget: notifies, never caps or stops spend (owner directive) ############
# Emails subscribers directly (no SNS). The ALB-5xx / Aurora-CPU alarms, ECS task-failure EventBridge rule and the
# SNS topic that fanned them out were removed with the compute they watched. TODO: alarms for the serverless compute
# (Lambda errors/throttles, API Gateway 5xx; $0.10/alarm-month each) need an SNS topic or a chatbot target first.
resource "aws_budgets_budget" "monthly" {
  name         = "${local.p}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
