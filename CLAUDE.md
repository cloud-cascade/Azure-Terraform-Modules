# CLAUDE.md - Azure Terraform Modules Repository Guide

This document provides comprehensive guidance for AI assistants working with the Azure Terraform Modules repository.

## Repository Overview

This is a **Terraform modules library** for Azure infrastructure, containing 100+ reusable modules for provisioning and managing Azure resources. The modules are designed to be consumed by infrastructure-as-code deployments and follow HashiCorp's standard module structure.

### Purpose
- Provide standardized, reusable Terraform modules for Azure services
- Ensure consistency across infrastructure deployments
- Enable infrastructure-as-code best practices
- Support both Azure native resources and Kubernetes/Helm deployments

### Technology Stack
- **IaC Tool**: Terraform (>= 0.13)
- **Cloud Provider**: Azure (azurerm provider >= 4.0.0)
- **Configuration Language**: HCL (HashiCorp Configuration Language)
- **CI/CD**: GitHub Actions with self-hosted runners
- **Code Quality**: TFSec, TFLint, terraform fmt

## Repository Structure

```
Azure-Terraform-Modules/
├── .github/
│   ├── workflows/           # CI/CD pipelines
│   ├── CODEOWNERS          # Code ownership (@CSG-NA/platform, @CSG-NA/architects)
│   └── pull_request_template.md
├── <module-name>/          # Individual module directories (100+)
│   ├── main.tf            # Primary resource definitions
│   ├── variables.tf       # Input variable declarations
│   ├── outputs.tf         # Output value declarations
│   ├── versions.tf        # Terraform and provider version constraints
│   ├── Readme.md          # Auto-generated module documentation
│   └── *.tf               # Additional files for complex modules
└── README.md              # Repository root documentation
```

## Module Categories

### Azure Infrastructure Modules
- **Compute**: aks, linuxVirtualMachine, windowsVirtualMachine
- **Storage**: storageAccount, storageContainer, blobContainerSas
- **Networking**: virtualNetwork, vnetPeering, publicIP, nsg, routeTable
- **Databases**: postgresqlFlexServer, cosposCluster, kustoCluster, redisCache
- **Security**: keyVault, keyVaultSecret, privateEndPoint, privateDns
- **Monitoring**: logAnalyticsWorkspace, applicationInsights, azureMonitorWorkspace
- **Integration**: apiManagement, eventHub, serviceBus, frontdoor
- **Identity**: userIdentity, roleAssignment

### Kubernetes/AKS Modules (aks* prefix)
- **Core**: aksNamespace, aksConfigMap, aksSecret, aksSecretBinary
- **Ingress/Gateway**: aksApplicationGateway, aksNginx, agic
- **Observability**: aksPrometheus, aksLoki, aksTempo, aksOpenTelemetry, aksKubeCost, aksOpenCost
- **Security**: aksCertManager, aksVault
- **Platform**: aksDapr, aksKeda, aksAWXOperator, aksGitHubRunners

### Helm & Kubernetes Resources
- helmRelease, kubernetesSecret

## File Naming Conventions

### Terraform Files
- **snake_case** for all `.tf` files
- Standard files: `main.tf`, `variables.tf`, `outputs.tf`, `versions.tf`
- Logical separation: `data.tf`, `identity.tf`, `role_assignment.tf`, `backup.tf`, `diagnostic_settings.tf`, etc.

### Module Directories
- **camelCase** for module directory names (e.g., `resourceGroup`, `aksApplicationGateway`)
- Prefix patterns:
  - `aks*` - Kubernetes/AKS-related modules
  - `azure*` - Azure-specific services
  - No prefix - General Azure resources

### Variables and Resources
- **snake_case** for variable names and resource identifiers
- Descriptive names that indicate purpose
- Type annotations required for all variables

## Module Structure Standards

### Required Files

Every module MUST contain:

1. **main.tf** - Primary resource definitions
   ```hcl
   resource "azurerm_resource_type" "name" {
     # Resource configuration
   }
   ```

2. **variables.tf** - Input variables with descriptions and types
   ```hcl
   variable "name" {
     description = "(Required/Optional) Clear description of the variable"
     type        = string|number|bool|any|list|map
     default     = null  # If optional
   }
   ```

3. **outputs.tf** - Output values for module consumers
   ```hcl
   output "id" {
     description = "The ID of the resource"
     value       = azurerm_resource_type.name.id
   }
   ```

4. **versions.tf** - Terraform and provider version constraints
   ```hcl
   terraform {
     required_providers {
       azurerm = {
         source  = "hashicorp/azurerm"
         version = ">=4.0.0"
       }
     }
     required_version = ">= 0.13"
   }
   ```

5. **Readme.md** - Auto-generated documentation (likely using terraform-docs)

### Optional Files

Complex modules MAY include:
- **data.tf** - Data source lookups
- **identity.tf** - Managed identity configurations
- **role_assignment.tf** - RBAC role assignments
- **backup.tf** - Backup configurations
- **diagnostic_settings.tf** - Diagnostic and monitoring settings
- **extensions.tf** - Resource extensions or add-ons
- **node_pool.tf** - Additional node pools (for AKS)

## Development Workflow

### Making Changes

1. **Create a Feature Branch**
   - Branch naming: Use descriptive names
   - Work on the designated branch (check git status for current branch)

2. **Modify Modules**
   - Make targeted changes to specific modules
   - Follow existing patterns and conventions
   - Update module documentation if adding/removing variables

3. **Format Code**
   ```bash
   terraform fmt -recursive
   ```

4. **Validate Changes**
   ```bash
   cd <module-directory>
   terraform init -backend=false
   terraform validate
   ```

5. **Commit Changes**
   - Write clear, descriptive commit messages
   - Follow conventional commit format when possible
   - Use the PR template changelog format

### Pull Request Process

1. **Create PR** using the template in `.github/pull_request_template.md`

2. **Fill Out Changelog**
   ```markdown
   ## [0.0.0]

   ### ModuleName - Added/Changed/Fixed/Removed
   #### Added
   - New features or variables
   #### Changed
   - Modifications to existing functionality
   #### Fixed
   - Bug fixes
   #### Removed
   - Deprecated features or variables
   ```

3. **Include Datacenter Plan Build**
   - PR template requires a datacenter plan build link
   - Build URL: https://git.t3.daimlertruck.com/CSG-NA/platform-datacenter/actions/workflows/datacenter-plan.yaml

4. **Wait for CI/CD Checks**
   - TFSec security scanning
   - TFLint linting
   - Terraform fmt validation
   - Terraform init & validate for deployments

5. **Code Review**
   - Reviewers: @CSG-NA/platform and @CSG-NA/architects (per CODEOWNERS)

### CI/CD Pipeline Details

The PR validation workflow (`.github/workflows/pr_validation.yaml`) runs:

1. **TFSec** - Security scanning with soft_fail enabled
   - Checks for security vulnerabilities and misconfigurations
   - Uses aquasecurity/tfsec-action@v1.0.3

2. **TFLint** - Terraform linting
   - Version: v0.44.1
   - Runs recursively with `tflint --recursive --color --force`

3. **Terraform Format Check**
   - Validates code formatting with `terraform fmt -check -recursive`
   - Fails if code is not properly formatted

4. **Terraform Validation**
   - Initializes and validates configurations in `./deployments/*/`
   - Ensures all configurations are syntactically valid

All jobs run on self-hosted runners: `[self-hosted, Linux, X64, large]`

## Code Conventions

### Terraform Best Practices

1. **Use Dynamic Blocks for Optional Nested Blocks**
   ```hcl
   dynamic "block_name" {
     for_each = lookup(var.config, "block_name", {}) != {} ? [var.config.block_name] : []
     content {
       # Block configuration
     }
   }
   ```

2. **Use lookup() for Optional Attributes**
   ```hcl
   attribute = lookup(var.config, "attribute_name", null)
   ```

3. **Lifecycle Rules for Tag Management**
   ```hcl
   lifecycle {
     ignore_changes = [
       tags["created_date"],
     ]
   }
   ```

4. **Type Flexibility with 'any'**
   - Use `type = any` for complex, nested configurations
   - Provide clear descriptions of expected structure

5. **Default Values**
   - Use `null` for optional Azure resource attributes
   - Use `{}` or `[]` for optional complex types
   - Document defaults in variable descriptions

### Variable Documentation

Variables MUST include:
- **(Required)** or **(Optional)** prefix in description
- Clear explanation of the variable's purpose
- Impact on resource creation (e.g., "Changing this forces a new resource to be created")
- Type annotation
- Default value if optional

Example:
```hcl
variable "location" {
  description = "(Required) The Azure Region where the Resource Group should exist. Changing this forces a new Resource Group to be created."
  type        = string
}

variable "tags" {
  description = "(Optional) A mapping of tags to assign to the resource."
  type        = map(any)
  default     = {}
}
```

### Resource Naming

1. **Resource Blocks**
   - Use descriptive but concise names
   - Avoid redundant prefixes (e.g., `azurerm_resource_group.resource_group` not `azurerm_resource_group.rg_resource_group`)

2. **Output Names**
   - Match common Azure resource attributes: `id`, `name`, `principal_id`, `endpoint`, etc.
   - Use descriptive names for custom outputs

### Comments

1. **Section Headers**
   ```hcl
   #--------------------------
   # Azure Kubernetes Cluster
   #--------------------------
   ```

2. **Inline Comments**
   - Use sparingly for complex logic
   - Explain "why" not "what"

## Common Patterns

### Module Dependencies

Many modules depend on the `roleAssignment` module for RBAC:
```hcl
module "rbac" {
  source         = "../roleAssignment"
  scope          = azurerm_resource_type.name.id
  roleAssignment = var.roleAssignment
}
```

### Provider Configuration

Modules do NOT define provider configurations. Consumers must configure providers:
```hcl
provider "azurerm" {
  features {}
}
```

### Module Consumption Pattern

```hcl
module "resource_group" {
  source   = "git::https://repo-url//resourceGroup"

  name     = "rg-example-001"
  location = "eastus"
  tags     = local.tags

  roleAssignment = [
    {
      principal_id         = data.azurerm_client_config.current.object_id
      role_definition_name = "Contributor"
    }
  ]
}
```

## Working with Specific Module Types

### Simple Resource Modules

Modules like `resourceGroup`, `publicIP`, `storageContainer`:
- Straightforward resource definition
- Minimal variable complexity
- Standard outputs (id, name)
- Often include RBAC via roleAssignment module

### Complex Multi-File Modules

Modules like `aks`, `apiManagement`, `linuxVirtualMachine`:
- Split across multiple .tf files for organization
- Many optional configuration blocks
- Extensive use of dynamic blocks
- Multiple output values
- May include data sources, extensions, and role assignments

### Kubernetes/Helm Modules

Modules with `aks*` prefix:
- Often use `helm_release` or `kubernetes_*` resources
- Depend on AKS cluster configuration
- May include service-specific configurations
- Common pattern: variables.tf, main.tf, output.tf

### APIM Post-Process Module

The `apimPostProcess` module is unique:
- Contains multiple product/API configurations
- Organized by service (demo, cms, dcp, etc.)
- Each service has separate files: `<service>-vars.tf`, `<service>-product.tf`, `<service>-api.tf`, `<service>-operations.tf`

## AI Assistant Guidelines

### When Modifying Modules

1. **Read Before Writing**
   - ALWAYS read existing module files before making changes
   - Understand current structure and patterns
   - Check for dependencies and related files

2. **Maintain Consistency**
   - Follow the existing module's patterns
   - Use the same formatting and naming conventions
   - Don't introduce new patterns without discussion

3. **Update All Related Files**
   - If adding a variable, update variables.tf AND Readme.md
   - If adding a resource, consider outputs.tf
   - If changing module interface, note breaking changes

4. **Version Constraints**
   - Keep azurerm provider at `>=4.0.0`
   - Keep terraform version at `>= 0.13`
   - Don't change version constraints without explicit request

5. **Testing Approach**
   - Run `terraform fmt -recursive` after changes
   - Run `terraform init -backend=false && terraform validate` in the module directory
   - Consider impact on existing deployments (breaking changes)

### When Creating New Modules

1. **Use Template Structure**
   - Create all required files: main.tf, variables.tf, outputs.tf, versions.tf
   - Use snake_case for filenames
   - Use camelCase for module directory name

2. **Follow Naming Conventions**
   - Use appropriate prefix (`aks*` for Kubernetes modules)
   - Use descriptive but concise names
   - Check existing modules for similar patterns

3. **Documentation**
   - Add descriptions to all variables
   - Include (Required) or (Optional) prefix
   - Document outputs with clear descriptions

4. **Standard Version Constraints**
   ```hcl
   terraform {
     required_providers {
       azurerm = {
         source  = "hashicorp/azurerm"
         version = ">=4.0.0"
       }
     }
     required_version = ">= 0.13"
   }
   ```

### When Troubleshooting

1. **Common Issues**
   - Formatting: Run `terraform fmt -recursive`
   - Validation: Check for syntax errors with `terraform validate`
   - Provider version: Ensure azurerm >=4.0.0 compatibility
   - Typos: Watch for common typos like "vaiables.tf" (should be "variables.tf")

2. **Module Dependencies**
   - Check for internal module references (e.g., `../roleAssignment`)
   - Verify data source dependencies
   - Consider resource dependencies and `depends_on`

3. **Variable Type Issues**
   - Use `type = any` for complex nested objects
   - Document expected structure in description
   - Provide examples in Readme.md

### Search and Navigation

When searching for specific functionality:
- **Resource type**: `grep -r "azurerm_<resource_type>"`
- **Variable name**: `grep -r "variable \"<name>\""`
- **Module usage**: Check module outputs and variables
- **Pattern examples**: Look at similar modules in the same category

### Quality Checklist

Before committing changes:
- [ ] Code is formatted with `terraform fmt -recursive`
- [ ] Module validates with `terraform validate`
- [ ] All variables have descriptions with (Required)/(Optional)
- [ ] All outputs have descriptions
- [ ] Version constraints match standards
- [ ] No sensitive values in plain text
- [ ] RBAC patterns followed for resource access
- [ ] Changelog updated in PR description
- [ ] Breaking changes clearly documented

## Additional Notes

### Typo Awareness

Some modules contain typos in filenames:
- `aksCertManager/vaiables.tf` (should be variables.tf)
- `aksGitHubRunners/vaiables.tf` (should be variables.tf)

When working with these modules, be aware of the actual filename.

### Provider Features

The azurerm provider requires a `features {}` block, typically provided by the consuming configuration, not the module itself.

### Tag Management

Many modules implement lifecycle rules to ignore changes to `tags["created_date"]`, allowing automated tag management without triggering resource updates.

### Module Versioning

This repository doesn't use traditional semantic versioning for individual modules. Version tracking appears to be managed through git commits and the changelog process in PRs.

### Security Considerations

- Use Azure-managed identities when possible
- Leverage Key Vault for secrets management
- Enable diagnostic settings for audit logs
- Follow least-privilege principle in RBAC assignments
- Review TFSec findings even though soft_fail is enabled

## Getting Help

- **Code Owners**: @CSG-NA/platform, @CSG-NA/architects
- **CI/CD Issues**: Check self-hosted runner status
- **Module Questions**: Review existing similar modules for patterns
- **Validation Errors**: Check Terraform and provider version compatibility

---

**Last Updated**: 2026-01-11
**Terraform Version**: >= 0.13
**AzureRM Provider Version**: >= 4.0.0
**Total Modules**: 100+
