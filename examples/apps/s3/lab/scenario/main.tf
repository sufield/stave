resource "aws_s3_bucket" "dev" {
  bucket = "dev-blog-awsgoat-bucket-${data.aws_caller_identity.current.account_id}"

  tags = {
    Name        = "Development bucket"
    Environment = "Dev"
  }
}


# ACL fixes required for AWS S3 APR 2023 updates.
resource "aws_s3_bucket_public_access_block" "dev" {
  bucket = aws_s3_bucket.dev.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "dev" {
  bucket = aws_s3_bucket.dev.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "dev" {
  depends_on = [
	aws_s3_bucket_public_access_block.dev,
	aws_s3_bucket_ownership_controls.dev,
  ]

  bucket = aws_s3_bucket.dev.id
  acl    = "public-read"
}

resource "aws_s3_bucket_policy" "allow_access_for_dev" {
  bucket = aws_s3_bucket.dev.bucket
  policy = data.aws_iam_policy_document.allow_get_list_access.json

  depends_on = [ aws_s3_bucket_acl.dev ]
}
data "aws_iam_policy_document" "allow_get_list_access" {
  statement {
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      aws_s3_bucket.dev.arn,
      "${aws_s3_bucket.dev.arn}/*",
    ]
  }
}
