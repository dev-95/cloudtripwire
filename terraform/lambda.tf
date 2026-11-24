# Zips src/ so the tripwire package sits at the zip root (handler tripwire.sweep.handler).
# Only stdlib + boto3 from the Lambda runtime are used, so there is nothing else to bundle.
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/.build/cloudtripwire.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc"]
  # Same file modes on Windows and Linux, so the hash (and the deploy) only changes with the code.
  output_file_mode = "0644"
}

resource "aws_cloudwatch_log_group" "sweep" {
  name              = "/aws/lambda/${local.name}-sweep"
  retention_in_days = 30
  tags              = var.tags
}

resource "aws_lambda_function" "sweep" {
  function_name    = "${local.name}-sweep"
  description      = "CloudTripwire daily zombie sweep"
  role             = aws_iam_role.sweep.arn
  runtime          = "python3.12"
  handler          = "tripwire.sweep.handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      MODE                  = var.mode
      REGIONS               = join(",", var.regions)
      SNAPSHOT_MAX_AGE_DAYS = tostring(var.snapshot_max_age_days)
      STOPPED_INSTANCE_DAYS = tostring(var.stopped_instance_days)
      NAT_IDLE_DAYS         = tostring(var.nat_idle_days)
      CHANNELS              = join(",", var.channels)
      ALERT_EMAIL           = var.alert_email
      STATE_TABLE           = aws_dynamodb_table.state.name
      ALERT_TOPIC_ARN       = aws_sns_topic.alerts.arn
    }
  }

  tags = var.tags

  # The log group must exist first, or Lambda would create one with no retention.
  depends_on = [aws_cloudwatch_log_group.sweep, aws_iam_role_policy.sweep]

  lifecycle {
    precondition {
      condition     = !contains(var.channels, "email") || var.alert_email != ""
      error_message = "alert_email is required when channels includes \"email\"."
    }
  }
}

resource "aws_cloudwatch_log_group" "ttl" {
  name              = "/aws/lambda/${local.name}-ttl"
  retention_in_days = 30
  tags              = var.tags
}

resource "aws_lambda_function" "ttl" {
  function_name    = "${local.name}-ttl"
  description      = "CloudTripwire hourly TTL enforcement"
  role             = aws_iam_role.ttl.arn
  runtime          = "python3.12"
  handler          = "tripwire.ttl.handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      MODE            = var.mode
      REGIONS         = join(",", var.regions)
      LAB_MODE        = tostring(var.lab_mode)
      LAB_GRACE_HOURS = tostring(var.lab_grace_hours)
      CHANNELS        = join(",", var.channels)
      ALERT_EMAIL     = var.alert_email
      STATE_TABLE     = aws_dynamodb_table.state.name
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  tags = var.tags

  depends_on = [aws_cloudwatch_log_group.ttl, aws_iam_role_policy.ttl]

  lifecycle {
    precondition {
      condition     = !contains(var.channels, "email") || var.alert_email != ""
      error_message = "alert_email is required when channels includes \"email\"."
    }
  }
}

resource "aws_cloudwatch_log_group" "killswitch" {
  name              = "/aws/lambda/${local.name}-killswitch"
  retention_in_days = 30
  tags              = var.tags
}

resource "aws_lambda_function" "killswitch" {
  function_name    = "${local.name}-killswitch"
  description      = "CloudTripwire leaked-key kill switch"
  role             = aws_iam_role.killswitch.arn
  runtime          = "python3.12"
  handler          = "tripwire.killswitch.handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      KILLSWITCH_MODE             = var.killswitch_mode
      KILLSWITCH_LOOKBACK_MINUTES = tostring(var.killswitch_lookback_minutes)
      REPORT_DELAY_MINUTES        = tostring(var.report_delay_minutes)
      REPORT_FUNCTION_ARN         = aws_lambda_function.report.arn
      SCHEDULER_ROLE_ARN          = aws_iam_role.scheduler.arn
      REGIONS                     = join(",", var.regions)
      CHANNELS                    = join(",", var.channels)
      ALERT_EMAIL                 = var.alert_email
      STATE_TABLE                 = aws_dynamodb_table.state.name
      ALERT_TOPIC_ARN             = aws_sns_topic.alerts.arn
    }
  }

  tags = var.tags

  depends_on = [aws_cloudwatch_log_group.killswitch, aws_iam_role_policy.killswitch]

  lifecycle {
    precondition {
      condition     = !contains(var.channels, "email") || var.alert_email != ""
      error_message = "alert_email is required when channels includes \"email\"."
    }
  }
}

resource "aws_cloudwatch_log_group" "report" {
  name              = "/aws/lambda/${local.name}-report"
  retention_in_days = 30
  tags              = var.tags
}

# 600 s: LookupEvents allows 2 requests/s per region, and the handler stops looking up
# with 60 s left (report.handler.BUDGET_RESERVE_MS) so it can still save and alert.
resource "aws_lambda_function" "report" {
  function_name    = "${local.name}-report"
  description      = "CloudTripwire leaked-key activity report (CloudTrail)"
  role             = aws_iam_role.report.arn
  runtime          = "python3.12"
  handler          = "tripwire.report.handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 600
  memory_size      = 256

  environment {
    variables = {
      REPORT_LOOKBACK_HOURS = tostring(var.report_lookback_hours)
      REGIONS               = join(",", var.regions)
      CHANNELS              = join(",", var.channels)
      ALERT_EMAIL           = var.alert_email
      STATE_TABLE           = aws_dynamodb_table.state.name
      ALERT_TOPIC_ARN       = aws_sns_topic.alerts.arn
    }
  }

  tags = var.tags

  depends_on = [aws_cloudwatch_log_group.report, aws_iam_role_policy.report]

  lifecycle {
    precondition {
      condition     = !contains(var.channels, "email") || var.alert_email != ""
      error_message = "alert_email is required when channels includes \"email\"."
    }
  }
}

# Scheduler invokes Lambda asynchronously, so Lambda's async retries apply (2 by default
# on a function error or timeout). A retried report could send a second alert, so no
# retries; the report-errors alarm reports the failure.
# https://docs.aws.amazon.com/lambda/latest/dg/with-eventbridge-scheduler.html
# https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html
resource "aws_lambda_function_event_invoke_config" "report" {
  function_name          = aws_lambda_function.report.function_name
  maximum_retry_attempts = 0
}
