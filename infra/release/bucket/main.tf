# One public, read-only artifact bucket in the provider's region. CloudFormation's
# Lambda Code.S3Bucket must be in the same region as the function, so the one-click
# install needs a copy of the zip in every supported region.
# Anyone can read releases/* and latest/*; only the release role can write.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "prefix" {
  type = string
}

data "aws_region" "current" {}

locals {
  public_prefixes = ["releases", "latest"]
}

resource "aws_s3_bucket" "this" {
  bucket = "${var.prefix}-${data.aws_region.current.region}"
}

# Bucket policies may grant public read; ACLs stay blocked (ownership enforced below).
resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

data "aws_iam_policy_document" "public_read" {
  statement {
    sid       = "PublicReadReleases"
    actions   = ["s3:GetObject"]
    resources = [for p in local.public_prefixes : "${aws_s3_bucket.this.arn}/${p}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_s3_bucket_policy" "public_read" {
  bucket     = aws_s3_bucket.this.id
  policy     = data.aws_iam_policy_document.public_read.json
  depends_on = [aws_s3_bucket_public_access_block.this]
}

output "name" {
  value = aws_s3_bucket.this.id
}

output "arn" {
  value = aws_s3_bucket.this.arn
}
