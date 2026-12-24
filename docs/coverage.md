# Coverage and Remediation Matrix

Generated from `cloud/control_registry.py` and the provider capability declarations in
`cloud/coverage.py`. Regenerate with `python scripts/generate_control_docs.py`.

The matrix describes what this repository can do today. Every entry point defaults to
audit-only; plan mode is non-mutating, and apply/rollback require explicit confirmation.

## Totals

- Controls: **78**
- Audited by default: **78**
- Plan-capable: **50**
- Apply-capable: **24**
- Rollback: **8** supported, **3** manual
- Playbook templates: **4** terraform, **2** cloudformation

## Provider Coverage

| Provider | Entry point | Modes | Controls | Plan | Apply | Rollback (supported / manual) | Playbooks (Terraform / CloudFormation) |
|---|---|---|---:|---:|---:|---:|---:|
| AWS | `pagerwesi aws` | audit, plan, apply, rollback | 23 | 7 | 7 | 6 / 1 | 4 / 2 |
| Azure | `pagerwesi azure` | audit, plan | 9 | 9 | 0 | 0 / 0 | 0 / 0 |
| GCP | `pagerwesi gcp` | audit, plan | 9 | 9 | 0 | 0 / 0 | 0 / 0 |
| Kubernetes | `pagerwesi k8s` | audit, plan | 4 | 4 | 0 | 0 / 0 | 0 / 0 |
| Docker | `pagerwesi docker` | audit | 4 | 0 | 0 | 0 / 0 | 0 / 0 |
| Secrets | `pagerwesi secrets --path PATH` | audit | 1 | 0 | 0 | 0 / 0 | 0 / 0 |
| Terraform plan | `pagerwesi terraform --path PLAN.json` | audit | 4 | 0 | 0 | 0 / 0 | 0 / 0 |
| Network / TLS | `pagerwesi network --endpoints HOST:PORT` | audit | 3 | 0 | 0 | 0 / 0 | 0 / 0 |
| Linux | `linux/harden.sh --mode audit` | audit, plan, apply | 4 | 4 | 4 | 2 / 2 | 0 / 0 |
| macOS | `macos/harden.sh --mode audit` | audit, plan, apply | 5 | 5 | 4 | 0 / 0 | 0 / 0 |
| Windows | `windows/harden.ps1 -Mode Audit` | audit, plan, apply | 4 | 4 | 4 | 0 / 0 | 0 / 0 |
| FreeBSD | `freebsd/harden.sh --mode audit` | audit, plan, apply | 4 | 4 | 3 | 0 / 0 | 0 / 0 |
| Alpine | `alpine/harden.sh --mode audit` | audit, plan, apply | 4 | 4 | 2 | 0 / 0 | 0 / 0 |

## Remediation Matrix

| Control | Provider | Intent | Plan | Apply | Rollback | Playbooks |
|---|---|---|---|---|---|---|
| AWS-ORG-001 | aws | Confirm each organization member account is assessable | no | no | none | - |
| AWS-ORG-CONFIG-001 | aws | Confirm organization-wide Config aggregation | no | no | none | - |
| AWS-ORG-CT-001 | aws | Confirm organization CloudTrail logging | no | no | none | - |
| AWS-ORG-GD-001 | aws | Confirm GuardDuty delegated administration | no | no | none | - |
| AWS-ORG-SH-001 | aws | Confirm Security Hub delegated administration | no | no | none | - |
| AWS-S3-001 | aws | Block public S3 access at account level | yes | yes | supported | terraform, cloudformation |
| AWS-S3-002 | aws | Reject public ACL grants | no | no | none | - |
| AWS-S3-003 | aws | Reject public bucket policies | no | no | none | - |
| AWS-S3-004 | aws | Block public access at bucket level | yes | yes | supported | terraform |
| AWS-S3-005 | aws | Enable default encryption | yes | yes | supported | - |
| AWS-S3-006 | aws | Enable versioning | yes | yes | manual | - |
| AWS-S3-007 | aws | Configure server access logging | no | no | none | - |
| AWS-IAM-001 | aws | Require root-user MFA | no | no | none | - |
| AWS-IAM-002 | aws | Enable IAM Access Analyzer | yes | yes | supported | - |
| AWS-CT-001 | aws | Keep a multi-region CloudTrail trail logging | no | no | none | - |
| AWS-CONFIG-001 | aws | Enable AWS Config recording | no | no | none | - |
| AWS-GD-001 | aws | Enable GuardDuty | no | no | none | - |
| AWS-SH-001 | aws | Enable Security Hub | no | no | none | - |
| AWS-EC2-001 | aws | Remove rules from default security groups | no | no | none | - |
| AWS-EBS-001 | aws | Enable EBS encryption by default | yes | yes | supported | terraform, cloudformation |
| AWS-RDS-001 | aws | Encrypt RDS DB instance storage | no | no | none | - |
| AWS-VPC-001 | aws | Enable VPC Flow Logs for every VPC | yes | yes | supported | terraform |
| AWS-KMS-001 | aws | Rotate eligible customer-managed keys | no | no | none | - |
| AZURE-IAM-001 | azure | Discover assessable subscriptions | yes | no | none | - |
| AZURE-STORAGE-001 | azure | Enforce HTTPS and modern TLS for Storage | yes | no | none | - |
| AZURE-STORAGE-002 | azure | Default Storage network access to deny | yes | no | none | - |
| AZURE-KV-001 | azure | Restrict Key Vault public network access | yes | no | none | - |
| AZURE-SQL-001 | azure | Enable Azure SQL server auditing | yes | no | none | - |
| AZURE-NET-001 | azure | Restrict internet-exposed administrative ports | yes | no | none | - |
| AZURE-SEC-001 | azure | Enable Defender for Cloud plans | yes | no | none | - |
| AZURE-LOG-001 | azure | Export subscription activity logs | yes | no | none | - |
| AZURE-LOG-002 | azure | Configure modern diagnostic settings | yes | no | none | - |
| GCP-IAM-001 | gcp | Discover assessable projects | yes | no | none | - |
| GCP-IAM-002 | gcp | Remove user-managed service-account keys | yes | no | none | - |
| GCP-STORAGE-001 | gcp | Reject public Cloud Storage IAM | yes | no | none | - |
| GCP-STORAGE-002 | gcp | Enable uniform bucket-level access | yes | no | none | - |
| GCP-KMS-001 | gcp | Rotate Cloud KMS keys | yes | no | none | - |
| GCP-NET-001 | gcp | Restrict internet-exposed administrative ports | yes | no | none | - |
| GCP-LOG-001 | gcp | Configure centralized logging sinks | yes | no | none | - |
| GCP-LOG-002 | gcp | Enable project audit logging | yes | no | none | - |
| GCP-SEC-001 | gcp | Review Security Command Center posture | yes | no | none | - |
| LINUX-FW-001 | linux | Enable a host firewall | yes | yes | manual | - |
| LINUX-SSH-001 | linux | Disable SSH root login | yes | yes | supported | - |
| LINUX-SSH-002 | linux | Disable SSH empty passwords | yes | yes | supported | - |
| LINUX-PATCH-001 | linux | Apply available package updates | yes | yes | manual | - |
| MACOS-FW-001 | macos | Enable firewall and stealth mode | yes | yes | none | - |
| MACOS-GK-001 | macos | Enable Gatekeeper | yes | yes | none | - |
| MACOS-PATCH-001 | macos | Enable scheduled update checks | yes | yes | none | - |
| MACOS-AUTH-001 | macos | Disable guest account | yes | yes | none | - |
| MACOS-DISK-001 | macos | Enable FileVault | yes | no | none | - |
| WINDOWS-FW-001 | windows | Enable firewall profiles | yes | yes | none | - |
| WINDOWS-SMB-001 | windows | Disable SMBv1 | yes | yes | none | - |
| WINDOWS-AUTH-001 | windows | Disable RID-501 guest account | yes | yes | none | - |
| WINDOWS-AUDIT-001 | windows | Enable logon and process auditing | yes | yes | none | - |
| K8S-NET-001 | k8s | Every namespace has at least one NetworkPolicy | yes | no | none | - |
| K8S-RBAC-001 | k8s | No cluster-admin bindings to non-system ServiceAccounts | yes | no | none | - |
| K8S-POD-001 | k8s | No pods running as privileged | yes | no | none | - |
| K8S-SEC-001 | k8s | Pod Security Standards enforcement is configured | yes | no | none | - |
| DOCKER-DAEMON-001 | docker | Docker daemon TLS is enabled | no | no | none | - |
| DOCKER-DAEMON-002 | docker | User namespace remapping is enabled | no | no | none | - |
| DOCKER-NET-001 | docker | No running containers use host networking | no | no | none | - |
| DOCKER-IMG-001 | docker | Running containers do not use floating latest image tags | no | no | none | - |
| SECRETS-001 | secrets | No hardcoded secrets are present in scanned files | no | no | none | - |
| TF-SEC-001 | terraform | Security group changes do not allow unrestricted ingress | no | no | none | - |
| TF-SEC-002 | terraform | S3 bucket changes do not configure public ACLs | no | no | none | - |
| TF-SEC-003 | terraform | IAM policy changes avoid wildcard actions | no | no | none | - |
| TF-SEC-004 | terraform | Resource changes include encryption at rest where supported | no | no | none | - |
| NET-TLS-001 | network | TLS endpoints negotiate TLS 1.2 or higher | no | no | none | - |
| NET-TLS-002 | network | TLS endpoints present a valid certificate | no | no | none | - |
| NET-PORT-001 | network | No unexpected open ports are reachable | no | no | none | - |
| FBSD-FW-001 | freebsd | Enable PF firewall | yes | yes | none | - |
| FBSD-SSH-001 | freebsd | Disable SSH root login | yes | yes | none | - |
| FBSD-SSH-002 | freebsd | Disable SSH empty passwords | yes | yes | none | - |
| FBSD-PATCH-001 | freebsd | Apply available security patches | yes | no | none | - |
| ALPINE-USER-001 | alpine | Non-root user exists for container execution | yes | yes | none | - |
| ALPINE-PKG-001 | alpine | No known vulnerable packages | yes | yes | none | - |
| ALPINE-FS-001 | alpine | Read-only root filesystem | yes | no | none | - |
| ALPINE-SHELL-001 | alpine | No unnecessary shell accounts | yes | no | none | - |

## Framework Mapping Coverage

Mappings are informative and must be validated against the exact licensed benchmark
and organizational scope before being used as compliance evidence.

| Framework | Reference counts |
|---|---|
| NIST CSF 2.0 | DE.CM (19), ID.AM (1), PR.AA (22), PR.DS (21), PR.IR (14), PR.PS (12) |
| ISO/IEC 27001:2022 Annex A | 5.15 (18), 5.16 (1), 5.17 (6), 5.9 (1), 8.12 (1), 8.13 (1), 8.15 (12), 8.16 (7), 8.20 (14), 8.24 (12), 8.3 (6), 8.8 (10), 8.9 (6) |
| CIS benchmark families | AWS Foundations - Cryptography (1), AWS Foundations - Database (1), AWS Foundations - IAM (2), AWS Foundations - Inventory (1), AWS Foundations - Logging (3), AWS Foundations - Monitoring (6), AWS Foundations - Networking (2), AWS Foundations - Storage (7), CIS Apple macOS Benchmark - Accounts (1), CIS Apple macOS Benchmark - FileVault (1), CIS Apple macOS Benchmark - Firewall (1), CIS Apple macOS Benchmark - Gatekeeper (1), CIS Apple macOS Benchmark - Updates (1), CIS Docker Benchmark - Docker daemon (2), CIS Docker Benchmark - Images (1), CIS Docker Benchmark - Networking (1), CIS FreeBSD Benchmark - Firewall (1), CIS FreeBSD Benchmark - Patch Management (1), CIS FreeBSD Benchmark - SSH (2), CIS Kubernetes Benchmark - Network (1), CIS Kubernetes Benchmark - Pod Security (2), CIS Kubernetes Benchmark - RBAC (1), CIS Linux Benchmarks - Host Firewall (1), CIS Linux Benchmarks - Patch Management (1), CIS Linux Benchmarks - SSH (2), CIS Microsoft Windows Benchmarks - Accounts (1), CIS Microsoft Windows Benchmarks - Audit Policy (1), CIS Microsoft Windows Benchmarks - Firewall (1), CIS Microsoft Windows Benchmarks - Network Protocols (1), Container Security - Accounts (1), Container Security - Filesystem (1), Container Security - Packages (1), Container Security - User (1), Google Cloud Foundations - Cryptography (1), Google Cloud Foundations - Identity (2), Google Cloud Foundations - Logging (2), Google Cloud Foundations - Monitoring (1), Google Cloud Foundations - Networking (1), Google Cloud Foundations - Storage (2), Microsoft Azure Foundations - Database (1), Microsoft Azure Foundations - Identity (1), Microsoft Azure Foundations - Key Vault (1), Microsoft Azure Foundations - Logging (2), Microsoft Azure Foundations - Networking (1), Microsoft Azure Foundations - Security (1), Microsoft Azure Foundations - Storage (2), Network Security - Certificate management (1), Network Security - Exposure management (1), Network Security - Transport encryption (1), Secrets Management - Source scanning (1), Terraform Security - Encryption (1), Terraform Security - Least privilege (1), Terraform Security - Network exposure (1), Terraform Security - Storage exposure (1) |

## Scope Notes

- **Audit** is always the default and requires least-privilege read access.
- **Plan** emits before/after recommendations without calling mutation APIs.
- **Apply** is limited to the controls marked `yes`; it requires `--yes` and review
  in a disposable environment first.
- **Rollback** is supported only where a manifest or backup can restore state.
  `manual` means the operator must recover the setting with platform tools.
- **Playbooks** are best-effort templates generated from plan/change manifests; review them before applying.
- Framework relationships are informative only and are not certification.
- **AWS**: Apply and rollback cover only the controls marked in the remediation matrix; the remaining checks are report-only. Rollback restores values recorded in the change manifest.
- **Azure**: Plan mode is non-mutating. Apply mode is not available for Azure.
- **GCP**: Plan mode is non-mutating. Apply mode is not available for GCP.
- **Kubernetes**: Plan mode is non-mutating. Apply mode is not available for Kubernetes.
- **Docker**: Report-only local scanner; apply is not available.
- **Secrets**: Report-only source-tree scanner; apply is not available.
- **Terraform plan**: Report-only plan review; apply is not available.
- **Network / TLS**: Report-only endpoint scanner; apply is not available.
- **Linux**: Apply mode creates a timestamped backup; rollback restores SSH configuration only. Firewall and package state require platform-native recovery.
- **macOS**: FileVault remains manual because recovery-key escrow must be controlled by the operator.
- **Windows**: Apply mode uses PowerShell ShouldProcess and requires Administrator privileges.
- **FreeBSD**: Security patch installation remains a manual operation.
- **Alpine**: Read-only root filesystem and shell-account checks are report-only.
