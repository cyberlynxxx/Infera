# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `4.0.x` | Yes |
| `3.0.x` | Security fixes only |
| `< 3.0.0` | No |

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
- **Safe parsing:** YAML is loaded via `yaml.SafeLoader`; Python code is parsed via stdlib `ast` without importing or executing target files; TypeScript/JavaScript, HCL, JSON, Helm templates, Dockerfiles, and CloudFormation intrinsics are evaluated in pure Python without executing external binaries.
- **Local workbench hardening:** `infera ui` binds strictly to `127.0.0.1` by default (refusing non-loopback hosts unless `--allow-remote` is passed) and enforces a per-session random CSRF token (`X-Infera-Token`) on all `POST` endpoints.
