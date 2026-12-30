# Control Reference — NLB

> Auto-generated from the built-in control catalog.
> Do not edit manually. Run: `go run ./internal/tools/gencontroldocs`
>
> Back to the [control reference index](../reference.md).

### CTL.NLB.MTLS.001

**NLB Listener Does Not Enforce Mutual TLS**

- **Severity:** medium
- **Type:** unsafe_state
- **Domain:** identity
- **Compliance:** nist_800_53_r5: IA-3, SC-8; soc2: CC6.1;

Network Load Balancer TLS listener does not enforce mutual TLS authentication. Without mTLS, the NLB verifies the server certificate to clients but does not verify client certificates — any client with network access can connect. For service-to-service communication, mTLS provides cryptographic identity verification at the transport layer, preventing unauthorized services from connecting even if they have network access.

**Remediation:** Enable mutual TLS authentication on the NLB listener. Configure a trust store with the CA certificate that signs client certificates, then set MutualAuthentication.Mode to "verify".

---

