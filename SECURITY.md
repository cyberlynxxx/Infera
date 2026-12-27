# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue.

- Use **GitHub Security Advisories** at [https://github.com/cyberlynxxx/infera/security/advisories](https://github.com/cyberlynxxx/infera/security/advisories) to submit a confidential report.
- Include reproduction steps, a minimal proof-of-concept configuration file (redacted of any real credentials), affected `infera-sec` version, and expected vs. actual behavior.

## Response Timeline

- **Acknowledgement:** Within 48 hours of receipt.
- **Triage & Assessment:** Within 5 business days.
- **Fix & Advisory:** Coordinated release and public credit (if requested) once a patch is verified.

## Security Design Guarantees

- **100% Offline:** `infera` makes zero outbound network calls at runtime and never requires cloud SDK credentials.
- **Deterministic Parsing:** Configurations are parsed with structured parsers (`python-hcl2`, `PyYAML`, `json`) without executing untrusted code (`yaml.SafeLoader`).
