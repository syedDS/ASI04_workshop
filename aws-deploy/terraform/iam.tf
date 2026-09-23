# ── EC2 Instance Profile (SSM only) ──────────────────────────────────────────

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    sid     = "EC2AssumeRole"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lab" {
  name               = "${var.workshop_name}-instance-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
  description        = "ASI04 lab EC2 role — SSM access only"
}

# AWS-managed policy — grants Session Manager the minimum it needs
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.lab.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# CloudWatch Logs write (for SSM session logs)
resource "aws_iam_role_policy_attachment" "cw_logs" {
  role       = aws_iam_role.lab.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsFullAccess"
}

resource "aws_iam_instance_profile" "lab" {
  name = "${var.workshop_name}-instance-profile"
  role = aws_iam_role.lab.name
}

# ── Auto-Teardown Lambda Role ─────────────────────────────────────────────────

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    sid     = "LambdaAssumeRole"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "teardown_lambda" {
  name               = "${var.workshop_name}-teardown-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  description        = "Auto-teardown Lambda — terminates tagged workshop instances"
}

data "aws_iam_policy_document" "teardown_lambda" {
  # Describe + terminate only instances tagged with this workshop
  statement {
    sid = "TerminateTaggedInstances"
    actions = [
      "ec2:DescribeInstances",
      "ec2:DescribeInstanceStatus",
      "ec2:TerminateInstances",
    ]
    resources = ["*"]
  }
  # Disable the EventBridge rule after first fire (one-shot teardown)
  statement {
    sid = "DisableEventBridgeRule"
    actions = [
      "events:DisableRule",
      "events:DescribeRule",
    ]
    resources = [
      "arn:aws:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/${var.workshop_name}-auto-teardown"
    ]
  }
  # CloudWatch Logs
  statement {
    sid = "CloudWatchLogs"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["arn:aws:logs:*:*:*"]
  }
}

resource "aws_iam_role_policy" "teardown_lambda" {
  name   = "teardown-policy"
  role   = aws_iam_role.teardown_lambda.id
  policy = data.aws_iam_policy_document.teardown_lambda.json
}
