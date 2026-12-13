data "aws_iam_policy_document" "catalog" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::northstar-catalog/*"]
  }
}

resource "aws_iam_policy" "catalog" {
  name   = "northstar-catalog-reader"
  policy = data.aws_iam_policy_document.catalog.json
}
