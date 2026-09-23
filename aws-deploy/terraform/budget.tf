# ── Budget Alarm ──────────────────────────────────────────────────────────────

resource "aws_budgets_budget" "workshop" {
  name        = "${var.workshop_name}-budget"
  budget_type = "COST"
  limit_unit  = "USD"
  time_unit   = "MONTHLY"

  # Alert at 80% — early warning
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  # Alert at 100% — threshold crossed
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  # Compute limit from participant count so it scales automatically
  limit_amount = tostring(ceil(var.participant_count * 0.167 * 12 * 1.3))
  # formula: (instances × $/hr) × 12hr/day × 1.3 safety margin, rounded up
  # Override with var.budget_alert_usd if you want a fixed ceiling instead
}

# ── Auto-Teardown Lambda ──────────────────────────────────────────────────────

data "archive_file" "teardown" {
  type        = "zip"
  source_file = "${path.module}/../lambda/auto_teardown.py"
  output_path = "${path.module}/../lambda/auto_teardown.zip"
}

resource "aws_lambda_function" "teardown" {
  function_name    = "${var.workshop_name}-auto-teardown"
  role             = aws_iam_role.teardown_lambda.arn
  handler          = "auto_teardown.handler"
  runtime          = "python3.12"
  filename         = data.archive_file.teardown.output_path
  source_code_hash = data.archive_file.teardown.output_base64sha256
  timeout          = 60

  environment {
    variables = {
      WORKSHOP_TAG = var.workshop_name
      RULE_NAME    = "${var.workshop_name}-auto-teardown"
    }
  }

  tags = { Name = "${var.workshop_name}-auto-teardown" }
}

# ── EventBridge Rule (fires once, N hours after apply) ────────────────────────

resource "aws_cloudwatch_event_rule" "teardown" {
  name                = "${var.workshop_name}-auto-teardown"
  description         = "Terminate workshop instances ${var.auto_teardown_hours}h after creation"
  # rate() fires repeatedly; the Lambda disables the rule on first invocation
  schedule_expression = "rate(${var.auto_teardown_hours} hours)"
  state               = "ENABLED"
  tags                = { Name = "${var.workshop_name}-auto-teardown" }
}

resource "aws_cloudwatch_event_target" "teardown" {
  rule      = aws_cloudwatch_event_rule.teardown.name
  target_id = "auto-teardown-lambda"
  arn       = aws_lambda_function.teardown.arn
}

resource "aws_lambda_permission" "teardown_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.teardown.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.teardown.arn
}

# ── CloudWatch Alarm — instance CPU idle (catches forgotten running labs) ─────

resource "aws_cloudwatch_metric_alarm" "idle_instances" {
  count               = var.participant_count
  alarm_name          = "${var.workshop_name}-p${count.index + 1}-idle"
  alarm_description   = "Participant ${count.index + 1} instance CPU has been below 2% for 2 hours — possible forgotten lab"
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 24  # 24 × 5min = 2hr
  metric_name         = "CPUUtilization"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Average"
  threshold           = 2
  treat_missing_data  = "notBreaching"

  dimensions = {
    InstanceId = aws_instance.participant[count.index].id
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  tags          = { Name = "${var.workshop_name}-p${count.index + 1}-idle" }
}

resource "aws_sns_topic" "alerts" {
  name = "${var.workshop_name}-alerts"
  tags = { Name = "${var.workshop_name}-alerts" }
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
