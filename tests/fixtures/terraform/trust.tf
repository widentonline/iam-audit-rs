# A CloudTrail bucket policy with no source pinned: every CloudTrail customer
# can ask the service to write here on their behalf.
resource "aws_s3_bucket_policy" "trail" {
  bucket = "audit-logs"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "TrailWrite"
      Effect = "Allow"
      Action = "s3:PutObject"
      Principal = {
        Service = "cloudtrail.amazonaws.com"
      }
      Resource = "arn:aws:s3:::audit-logs/*"
    }]
  })
}

# The same trust, written correctly.
data "aws_iam_policy_document" "trail_pinned" {
  statement {
    sid     = "TrailWritePinned"
    actions = ["s3:PutObject"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    resources = ["arn:aws:s3:::audit-logs/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = ["111122223333"]
    }
  }
}
