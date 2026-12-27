# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.0.x` | Yes |
| `0.2.x` | Security fixes only |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Report suspected security vulnerabilities privately rather than opening a public GitHub issue.

- Open a draft advisory at [https://github.com/cyberlynxxx/infera/security/advisories](https://github.com/cyberlynxxx/infera/security/advisories).
- Include reproduction steps, a minimal configuration sample with any secrets redacted, the affected version, and expected versus actual behavior.

## Response Timeline

- **Acknowledgement:** Within 48 hours of receipt.
- **Triage:** Within 5 business days.
- **Patch & Advisory:** Coordinated release once a fix is verified.

## Runtime Guarantees

- **Offline execution:** `infera` performs no outbound network calls at runtime and does not require cloud SDK credentials.
- **Safe parsing:** YAML is loaded via `yaml.SafeLoader`; HCL, JSON, Helm templates, and CloudFormation intrinsics are evaluated in pure Python without executing external binaries or shell commands.
