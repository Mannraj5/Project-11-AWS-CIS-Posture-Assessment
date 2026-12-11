output "settings" {
  description = "Quick wins applied per account."
  value = {
    mgmt = module.baseline_mgmt.settings
    dev  = module.baseline_dev.settings
    prod = module.baseline_prod.settings
  }
}
