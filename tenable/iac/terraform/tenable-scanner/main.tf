// Provision a Tenable Nessus Scanner as code and link it to Tenable.io.
//
// Pattern mirrors the Qualys side: Terraform stands up the VM per region; a linking key
// (from Vault) registers it on boot; Ansible finishes config. vSphere example — swap the
// provider for aws/azurerm/google as needed.

terraform {
  required_version = ">= 1.6"
  required_providers {
    vsphere = { source = "hashicorp/vsphere", version = "~> 2.6" }
  }
}

variable "region"      { type = string }  // apac | emea | namer
variable "network"     { type = string }
variable "scanner_ova" { type = string, default = "nessus-scanner-ova" }
variable "linking_key" {
  type        = string
  sensitive   = true
  description = "Tenable linking key; injected from Vault, never hard-coded."
}

resource "vsphere_virtual_machine" "nessus_scanner" {
  name             = "nessus-scanner-${var.region}"
  resource_pool_id = data.vsphere_compute_cluster.cluster.resource_pool_id
  datastore_id     = data.vsphere_datastore.ds.id
  num_cpus         = 4
  memory           = 8192
  guest_id         = "otherLinux64Guest"

  network_interface { network_id = data.vsphere_network.net.id }

  // Cloud-init runs `nessuscli managed link` with the key on first boot.
  extra_config = {
    "guestinfo.tenable.linking_key" = var.linking_key
    "guestinfo.tenable.groups"      = var.region
  }

  lifecycle { prevent_destroy = true }  // never rebuild a live scanner mid-scan

  tags = [var.region, "vulnerability-management", "scanner-fleet"]
}

// data blocks (cluster/datastore/network) omitted from scaffold — fill per environment.
