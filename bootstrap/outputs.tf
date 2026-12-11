# These become GitHub repository secrets (docs/lab-guide.md, step 4).

output "scan_role_mgmt_arn" {
  description = "GitHub secret AWS_SCAN_ROLE_MGMT."
  value       = module.scan_role_mgmt.role_arn
}

output "scan_role_dev_arn" {
  description = "GitHub secret AWS_SCAN_ROLE_DEV."
  value       = module.scan_role_dev.role_arn
}

output "scan_role_prod_arn" {
  description = "GitHub secret AWS_SCAN_ROLE_PROD."
  value       = module.scan_role_prod.role_arn
}
