provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project    = var.name_prefix
      ManagedBy  = "terraform"
      Repository = "cognito-federation-hub"
      Purpose    = "reference-demo"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

data "aws_partition" "current" {}
