# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub Issues.

If you discover a bypass, privilege-escalation bug, secret leak, or snapshot/rollback safety flaw:
- Use GitHub **Private Vulnerability Reporting** under the **Security → Advisories** tab of `akshatrawat095/AgentGuard`.
- Include the output of `agentguard doctor`, your OS/architecture, AgentGuard version/commit, and minimal reproduction steps.

Before submitting a report, please check [THREAT_MODEL.md](THREAT_MODEL.md) to confirm whether the behavior falls inside `v0.1.0` guarantees or documented out-of-scope boundaries (such as raw-socket bypasses without `--sandbox`, L4 pinned-TLS body opacity, or compromised host OS).

## Verifying Release Artifacts

Preview `v0.1.x` binaries are unsigned. Every tagged release ships with:
- `SHA256SUMS.txt` checksums for all archives
- GitHub build provenance attestations (`actions/attest-build-provenance@v2`)

Verify an archive cleanly with the GitHub CLI before running:

```sh
gh attestation verify <archive-file> --owner akshatrawat095
```
