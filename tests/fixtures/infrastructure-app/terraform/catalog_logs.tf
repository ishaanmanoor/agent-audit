resource "aws_cloudwatch_log_group" "catalog" {
  name              = "/northstar/catalog"
  retention_in_days = 365
}
