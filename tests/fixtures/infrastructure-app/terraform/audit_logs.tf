resource "aws_cloudwatch_log_group" "operations" {
  name              = "/northstar/operations"
  retention_in_days = 7
}
