# Maintainer-only: the public artifact buckets for the one-click CloudFormation install
# and the role GitHub Actions (release.yml) assumes to upload to them. Users never
# deploy this. Apply once, from the maintainer's account:
#   terraform -chdir=infra/release init
#   terraform -chdir=infra/release apply -var="cli_profile=tripwire-test"
# State stays local (*.tfstate is gitignored).

terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "cli_profile" {
  description = "AWS CLI profile of the account that owns the buckets."
  type        = string
}

variable "bucket_prefix" {
  description = "Buckets are named <prefix>-<region>. Must match the default in cloudformation/cloudtripwire.yaml and RELEASE_BUCKET_PREFIX in release.yml."
  type        = string
  default     = "cloudtripwire-artifacts"
}

variable "github_repo" {
  description = "Only release tags of this repository may assume the upload role."
  type        = string
  default     = "dev-95/cloudtripwire"
}

# GitHub's OIDC subject can name the repo with immutable IDs instead
# (repo:<owner>@<owner_id>/<repo>@<repo_id>:...); this repo's tokens do (seen in
# CloudTrail 2026-12-04). The IDs also stop a recreated repo with the same name matching.
variable "github_repo_with_ids" {
  description = "The repository as GitHub's ID-based OIDC subject names it: <owner>@<owner_id>/<repo>@<repo_id>."
  type        = string
  default     = "dev-95@115134720/cloudtripwire@1431444934"
}

# One provider per supported region (decided 2026-12-04; must match RELEASE_REGIONS in
# release.yml and the README's one-click table). Terraform 1.5 can't for_each providers.
provider "aws" {
  region  = "us-east-1"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "us_east_2"
  region  = "us-east-2"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "us_west_2"
  region  = "us-west-2"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "ca_central_1"
  region  = "ca-central-1"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "eu_west_1"
  region  = "eu-west-1"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "eu_central_1"
  region  = "eu-central-1"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "ap_south_1"
  region  = "ap-south-1"
  profile = var.cli_profile
}

provider "aws" {
  alias   = "ap_southeast_1"
  region  = "ap-southeast-1"
  profile = var.cli_profile
}

module "us_east_1" {
  source = "./bucket"
  prefix = var.bucket_prefix
}

module "us_east_2" {
  source    = "./bucket"
  providers = { aws = aws.us_east_2 }
  prefix    = var.bucket_prefix
}

module "us_west_2" {
  source    = "./bucket"
  providers = { aws = aws.us_west_2 }
  prefix    = var.bucket_prefix
}

module "ca_central_1" {
  source    = "./bucket"
  providers = { aws = aws.ca_central_1 }
  prefix    = var.bucket_prefix
}

module "eu_west_1" {
  source    = "./bucket"
  providers = { aws = aws.eu_west_1 }
  prefix    = var.bucket_prefix
}

module "eu_central_1" {
  source    = "./bucket"
  providers = { aws = aws.eu_central_1 }
  prefix    = var.bucket_prefix
}

module "ap_south_1" {
  source    = "./bucket"
  providers = { aws = aws.ap_south_1 }
  prefix    = var.bucket_prefix
}

module "ap_southeast_1" {
  source    = "./bucket"
  providers = { aws = aws.ap_southeast_1 }
  prefix    = var.bucket_prefix
}

locals {
  bucket_arns = [
    module.us_east_1.arn,
    module.us_east_2.arn,
    module.us_west_2.arn,
    module.ca_central_1.arn,
    module.eu_west_1.arn,
    module.eu_central_1.arn,
    module.ap_south_1.arn,
    module.ap_southeast_1.arn,
  ]
}

# --- GitHub Actions OIDC: release.yml uploads without stored AWS keys ---

# No thumbprint_list: AWS verifies GitHub's OIDC certificate itself.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "release_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only v* tag pushes of this repository (release.yml runs on those), in either
    # subject format GitHub uses.
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "repo:${var.github_repo}:ref:refs/tags/v*",
        "repo:${var.github_repo_with_ids}:ref:refs/tags/v*",
      ]
    }
  }
}

resource "aws_iam_role" "release" {
  name                 = "cloudtripwire-release"
  description          = "GitHub Actions release.yml: upload release artifacts to the public buckets"
  assume_role_policy   = data.aws_iam_policy_document.release_assume.json
  max_session_duration = 3600
}

# Write only, only under releases/ and latest/. No Delete (CI's IAM guard checks this file).
data "aws_iam_policy_document" "release" {
  statement {
    sid     = "UploadArtifacts"
    actions = ["s3:PutObject"]
    resources = flatten([
      for arn in local.bucket_arns : ["${arn}/releases/*", "${arn}/latest/*"]
    ])
  }
}

resource "aws_iam_role_policy" "release" {
  name   = "cloudtripwire-release"
  role   = aws_iam_role.release.id
  policy = data.aws_iam_policy_document.release.json
}

output "release_role_arn" {
  description = "Set as the RELEASE_ROLE_ARN repository variable (Settings > Secrets and variables > Actions > Variables)."
  value       = aws_iam_role.release.arn
}

output "buckets" {
  value = [
    module.us_east_1.name,
    module.us_east_2.name,
    module.us_west_2.name,
    module.ca_central_1.name,
    module.eu_west_1.name,
    module.eu_central_1.name,
    module.ap_south_1.name,
    module.ap_southeast_1.name,
  ]
}
