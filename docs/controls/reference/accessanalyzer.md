# Control Reference — ACCESSANALYZER

> Auto-generated from the built-in control catalog.
> Do not edit manually. Run: `go run ./internal/tools/gencontroldocs`
>
> Back to the [control reference index](../reference.md).

### CTL.ACCESSANALYZER.ENABLED.001

**IAM Access Analyzer Must Be Enabled**

- **Severity:** high
- **Type:** unsafe_state
- **Domain:** detection
- **Compliance:** cis_aws_v3.0: 1.20; fedramp_moderate: SI-4; nist_800_53_r5: AU-2, SI-4; pci_dss_v4.0: 11.3.1; soc2: CC6.1, CC7.2;

IAM Access Analyzer is not enabled. Access Analyzer identifies resources shared with external entities and validates IAM policies against best practices. Without it, unintended cross-account or public resource sharing goes undetected.

**Remediation:** Enable IAM Access Analyzer with an account or organization zone of trust to detect unintended resource sharing.

---

