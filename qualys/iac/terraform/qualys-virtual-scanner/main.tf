// Provision a Qualys Virtual Scanner Appliance as code.
//
// The pattern (JD: "provisioning frameworks", "infrastructure-as-code"):
//   1. Terraform stands up the VM from the Qualys virtual scanner image in each region.
//   2. A personalization code (pulled from the Qualys API / Vault) registers it on boot.
//   3. Ansible (../ansible) finishes config + assigns it to the region's asset group.
//
// This is a vSphere example; swap the provider block for aws/azurerm/google as needed.

terraform {
  required_version = ">= 1.6"
  required_providers {
    vsphere = { source = "hashicorp/vsphere", version = "~> 2.6" }
  }
}

variable "region"              { type = string }  // apac | emea | namer
variable "datacenter"          { type = string }
variable "cluster"             { type = string }
variable "network"             { type = string }
variable "scanner_image"       { type = string, default = "qualys-virtual-scanner-ova" }
variable "personalization_code" {
  type        = string
  sensitive   = true
  description = "Per-appliance code from the Qualys API; injected from Vault, never hard-coded."
}

resource "vsphere_virtual_machine" "qualys_scanner" {
  name             = "qualys-scanner-${var.region}"
  resource_pool_id = data.vsphere_compute_cluster.cluster.resource_pool_id
  datastore_id     = data.vsphere_datastore.ds.id
  num_cpus         = 4
  memory           = 8192
  guest_id         = "otherLinux64Guest"

  network_interface { network_id = data.vsphere_network.net.id }

  // Personalization code handed to the appliance via guestinfo on first boot.
  extra_config = {
    "guestinfo.qualys.perscode" = var.personalization_code
  }

  lifecycle {
    // Never let a plan silently rebuild a live scanner mid-scan.
    prevent_destroy = true
  }

  tags = [var.region, "vulnerability-management", "scanner-fleet"]
}

// data blocks (cluster/datastore/network) omitted from scaffold — fill per environment.
