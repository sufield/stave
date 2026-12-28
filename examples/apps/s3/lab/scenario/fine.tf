# Not from AWSGoat: a bucket that is fine, to show that it isn't reported. AWS
# keeps the public out of every new bucket unless someone lets it in.
resource "aws_s3_bucket" "fine" {
  bucket = "fine-bucket-${data.aws_caller_identity.current.account_id}"
}
