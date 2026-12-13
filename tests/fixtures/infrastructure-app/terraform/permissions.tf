data "aws_iam_policy_document" "worker" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["arn:aws:s3:::northstar-artifacts/*"]
  }
}

resource "aws_iam_policy" "worker" {
  name   = "northstar-worker"
  policy = data.aws_iam_policy_document.worker.json
}
