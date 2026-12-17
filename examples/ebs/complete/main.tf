## Managed By : CloudDrove
## Copyright @ CloudDrove. All Right Reserved.

provider "aws" {
  region = "ca-central-1"
}

module "ebs" {
  source = "../../../modules/ebs"

  enabled                       = true
  enable_default_ebs_encryption = true
}
