# PQC-01-STIG-V1R1

## A STIG-Style Control Set for Post-Quantum Cryptography

**This is an independent NouchiX publication. DISA, NSA, NIST and the Department of War did not write, review or approve it. It is not an official STIG.**

| Field | Value |
| --- | --- |
| **Document ID** | PQC-01-STIG-V1R1 |
| **Author** | NouchiX / SecRed Knowledge Inc. |
| **Version** | 1.2 |
| **Date** | December 31, 2026 |
| **Status** | Draft for public comment |
| **Distribution** | Public |
| **Contact** | contact@nouchix.com · nouchix.com |

Version 1.2 replaces every earlier copy of this document. [Appendix B](#appendix-b-what-changed-in-version-12) lists the corrections. If you assessed a system against version 1.0 or 1.1, read it first: **earlier versions accepted ML-KEM-768 and ML-DSA-65 for National Security Systems, which CNSA 2.0 does not allow.**

---

## Contents

* [Summary](#summary)
* [1. Why this control set exists](#1-why-this-control-set-exists)
* [2. Which profile applies to you](#2-which-profile-applies-to-you)
* [3. Core controls](#3-core-controls)
* [4. AI agent and MCP controls](#4-ai-agent-and-mcp-controls)
* [5. Building and checking a CBOM](#5-building-and-checking-a-cbom)
* [6. How to run an assessment](#6-how-to-run-an-assessment)
* [7. Relationship to KHEPRA](#7-relationship-to-khepra)
* [8. References](#8-references)
* [Appendix A: Control mapping data](#appendix-a-control-mapping-data)
* [Appendix B: What changed in version 1.2](#appendix-b-what-changed-in-version-12)

---

## Summary

Federal policy now sets dates for moving to post-quantum cryptography (PQC), and NIST has published the algorithms. As of December 2026, we are not aware of a DISA STIG dedicated to PQC. This document offers a testable checklist that teams can use while they wait for official guidance.

It contains 17 controls:

* **12 core controls** covering algorithms, parameter sets, validated modules, key handling, certificates, inventory, testing, logging and rollback.
* **5 supplementary controls** for AI agents and the Model Context Protocol (MCP).

Each control has a severity, a NIST SP 800-53 mapping, a Control Correlation Identifier (CCI), a check and a fix. Severities, time limits and other thresholds are NouchiX recommendations unless the text cites a source. Official policy always takes precedence.

---

## 1. Why this control set exists

### 1.1 The dates

| Source | Applies to | Requirement |
| --- | --- | --- |
| CNSSP 15 and CNSA 2.0 | National Security Systems (NSS) | From January 1, 2027, new acquisitions must be CNSA 2.0 compliant unless otherwise noted. By December 31, 2030, equipment that cannot support CNSA 2.0 is phased out. By December 31, 2031, CNSA 2.0 use is mandatory unless otherwise noted. |
| Department of War PQC Strategy (April 2026) | All Department of War systems, NSS and non-NSS | Support PQC or be phased out by December 31, 2030. Use PQC by December 31, 2031, unless otherwise noted. |
| Executive order on cryptographic security (June 22, 2026) | Federal high value assets and high impact systems | Post-quantum key establishment by December 31, 2030. Post-quantum digital signatures by December 31, 2031. |

Contractors should confirm which of these reach them through their contracts.

### 1.2 The threat

Quantum computers create two different risks, and the difference matters when setting priorities.

* **Confidentiality: harvest now, decrypt later.** An adversary can record traffic today and decrypt it once a capable quantum computer exists. This affects key establishment and public-key encryption, such as ECDH and RSA key transport. Data that must stay secret for many years is already exposed.
* **Authenticity: forgery later.** A capable quantum computer could forge RSA and ECDSA signatures. Recording a signature today does not reveal a secret, so this is not a harvesting risk. It matters for long-lived roots of trust, firmware signing, and records that must still be trusted years from now.

On December 2 and December 30, 2026, U.S. agencies called for faster migration. The December 30 statement said that recent mathematical discoveries pose a risk to some traditional public-key cryptography. It lists these for priority action:

1. **Most urgent:** DSA, deprecated Diffie-Hellman groups such as IKE groups 22, 23 and 24, and pairing-based cryptography.
2. **Next:** prime-field elliptic curve cryptography other than P-384 or P-521, such as ECDH P-256, ECDSA P-256 and Ed25519.

### 1.3 AI agents

NSA's May 2026 information sheet on MCP describes a protocol whose security depends heavily on how each team implements it. It recommends signing and verifying MCP messages. In April 2026, six agencies from Australia, Canada, New Zealand, the United Kingdom and the United States published joint guidance on agentic AI. It covers privilege, design and configuration, behavior, structural, and accountability risks.

Section 4 proposes how to meet those concerns with post-quantum algorithms. That extension is our own and does not come from either document.

---

## 2. Which profile applies to you

Choose a profile for each system before you begin. Record the choice and the reason for it.

| Operation | NSS profile (CNSA 2.0) | Non-NSS profile |
| --- | --- | --- |
| Key establishment | **ML-KEM-1024** only | ML-KEM-768 minimum; ML-KEM-1024 preferred for long-lived data |
| Digital signatures | **ML-DSA-87** only | ML-DSA-65 minimum, or SLH-DSA |
| Software and firmware signing | LMS or XMSS (NIST SP 800-208), or ML-DSA-87 | LMS, XMSS, ML-DSA-65 or stronger, or SLH-DSA |
| Symmetric encryption | AES-256 | AES-256 recommended |
| Hashing | SHA-384 or SHA-512 | SHA-256 or stronger |

* **The NSS profile** follows NSA's CNSA 2.0 suite. The authorizing official (AO) and current CNSS policy decide any exception.
* **The non-NSS profile** is a NouchiX recommendation built on NIST-approved algorithms. Systems that handle Controlled Unclassified Information (CUI) usually fall here, unless a contract or customer requires CNSA 2.0.
* **SLH-DSA is not approved for NSS.** NIST standardized it in FIPS 205, but NSA's CNSA 2.0 FAQ excludes it.
* **LMS and XMSS exception.** Those standards specify their own hash functions, including SHA-256/192, which NSA prefers for LMS. That use is not a hashing finding.
* **If you are unsure whether a system is an NSS, ask the AO.** Do not assume that it is not.

---

## 3. Core controls

**Result values:** PASS, FAIL or NOT APPLICABLE. Record evidence for each one.

### PQC-01-000010: Approved algorithms

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-13, Cryptographic Protection | CCI-002450 |

**Finding.** The system uses cryptographic algorithms that its profile does not allow.

**Check.**

1. List the algorithms in use from configuration files, TLS and IKE proposals, certificates, and the CBOM (PQC-01-000090).
2. Compare each one with the table in [Section 2](#2-which-profile-applies-to-you).
3. Check for the priority algorithms in [Section 1.2](#12-the-threat).
4. Treat ECDH as acceptable only as one part of a hybrid that meets PQC-01-000060.

* **PASS:** Every algorithm is allowed by the profile, or is covered by a dated migration plan that the AO or risk owner has accepted.
* **FAIL:** Any algorithm is outside the profile and has no accepted plan. DSA, IKE groups 22 to 24, or pairing-based cryptography is present with no immediate mitigation.

**Fix.** Replace the algorithm. Disable configurations that allow a downgrade to a prohibited option. Until CNSA 2.0 is feasible for an NSS, the December 30, 2026 statement points to CNSA 1.0 as the interim step.

### PQC-01-000020: ML-DSA parameter set

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-13, Cryptographic Protection | CCI-002450 |

**Finding.** The system uses an ML-DSA parameter set below the one its profile requires.

**Check.** Identify the parameter set from the algorithm identifier, and confirm it by size:

| Parameter set | NIST category | Public key | Signature | NSS profile | Non-NSS profile |
| --- | --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 1,312 bytes | 2,420 bytes | **Not allowed** | Not recommended |
| ML-DSA-65 | 3 | 1,952 bytes | 3,309 bytes | **Not allowed** | Minimum |
| ML-DSA-87 | 5 | 2,592 bytes | 4,627 bytes | **Required** | Allowed |

* **PASS (NSS):** Every ML-DSA key and signature uses ML-DSA-87, and verifiers reject the smaller sets.
* **PASS (non-NSS):** Every ML-DSA key and signature uses ML-DSA-65 or ML-DSA-87, and verifiers reject ML-DSA-44.
* **FAIL:** Any smaller parameter set is generated or accepted.

**Fix.** Move to the required parameter set. Reissue the affected keys and certificates, and update verifiers to reject smaller sets.

### PQC-01-000030: ML-KEM parameter set

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-13, Cryptographic Protection | CCI-002450 |

**Finding.** The system uses an ML-KEM parameter set below the one its profile requires.

**Check.** Identify the parameter set from the negotiated group or algorithm identifier, and confirm it by size:

| Parameter set | NIST category | Encapsulation key | Ciphertext | NSS profile | Non-NSS profile |
| --- | --- | --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 bytes | 768 bytes | **Not allowed** | Not recommended |
| ML-KEM-768 | 3 | 1,184 bytes | 1,088 bytes | **Not allowed** | Minimum |
| ML-KEM-1024 | 5 | 1,568 bytes | 1,568 bytes | **Required** | Allowed |

* **PASS (NSS):** Every ML-KEM operation uses ML-KEM-1024, and the system rejects the smaller sets.
* **PASS (non-NSS):** Every ML-KEM operation uses ML-KEM-768 or ML-KEM-1024, and the system rejects ML-KEM-512.
* **FAIL:** Any smaller parameter set is offered, negotiated or accepted.

**Fix.** Move to the required parameter set. Add a test that fails if a library update silently changes it.

### PQC-01-000040: Validated and side-channel-resistant modules

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-13, Cryptographic Protection | CCI-002450 |

**Finding.** PQC operations run in a module that is not validated for those algorithms, or that has no documented protection against timing attacks.

**Check.**

1. Identify the module and exact version that performs each PQC operation.
2. Find its certificate on the [NIST CMVP list](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules). Confirm that the certificate is active and that its **approved algorithms** include the ones you use. A validated module may cover ML-KEM but not ML-DSA.
3. Confirm that the module runs in its approved mode, on a tested or vendor-affirmed platform.
4. Review the vendor's statement on constant-time behavior and its security advisories.

* **PASS:** An active FIPS 140 certificate lists every PQC algorithm in use, and the vendor documents its protection against timing attacks.
* **FAIL:** No certificate covers the algorithms in use where validation is required. A home-grown or research implementation is in the production path.

**Fix.** Move to a validated module. Certificates reported as active in late 2026 include #5586 (OpenSSL FIPS Provider) and #5581 (Go Cryptographic Module), both listing ML-KEM and ML-DSA, and #5298 (AWS-LC 3), listing ML-KEM but not ML-DSA. Check the CMVP list yourself, because status changes. liboqs and Cloudflare CIRCL are useful open-source libraries, but we know of no FIPS 140 certificate for either.

### PQC-01-000050: Broken, unselected or pre-standard algorithms

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-13, Cryptographic Protection | CCI-002450 |

**Finding.** The system relies on a post-quantum algorithm that is broken, was not standardized, or predates the final standard.

**Check.**

Search the CBOM, SBOM, source code and protocol settings for:

| Algorithm | Status |
| --- | --- |
| SIKE / SIDH | Broken in 2022 (Castryck and Decru) |
| Rainbow | Proposed parameters broken in 2022 (Beullens) |
| GeMSS, NTRU Prime | Not standardized by NIST |
| Pre-standard Kyber and Dilithium | Not interoperable with final FIPS 203 and FIPS 204 |

* **PASS:** None of these is used in production.
* **FAIL:** Any of these is used in production. Treat SIKE, SIDH and Rainbow as requiring immediate removal.

**Fix.** Replace key establishment with ML-KEM (FIPS 203) and signatures with ML-DSA (FIPS 204), at the parameter set your profile requires.

### PQC-01-000060: Key establishment during transition

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | SC-8(1), Cryptographic Protection | CCI-002421 |

**Finding.** Network connections still depend on classical key establishment alone, or use a hybrid that is not standardized.

**Check.**

1. Capture or query the negotiated key establishment for each critical connection.
2. For TLS 1.3 hybrids, confirm that the group is defined in RFC 10024.

| Group (RFC 10024) | NSS profile | Non-NSS profile |
| --- | --- | --- |
| SecP384r1MLKEM1024 | Acceptable where a hybrid is needed | Acceptable |
| X25519MLKEM768 | Not allowed (ML-KEM-768) | Acceptable |
| SecP256r1MLKEM768 | Not allowed (ML-KEM-768) | Acceptable |

**A hybrid is optional.** NSA does not require one for security, and accepts that some standards or interoperability needs may call for one. ML-KEM on its own is not a finding.

* **PASS:** Critical connections use ML-KEM at the required parameter set, alone or in a standardized hybrid.
* **FAIL:** A critical connection uses classical key establishment alone with no accepted migration plan, or uses a non-standard hybrid.

**Fix.** Enable ML-KEM or a standardized hybrid on both endpoints, then remove classical-only options. For IKEv2, RFC 9370 defines how to combine multiple key exchanges.

### PQC-01-000070: Key generation, storage and lifecycle

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | SC-12, Cryptographic Key Establishment and Management; SC-28(1), Cryptographic Protection | CCI-002430, CCI-002475 |

**Finding.** PQC private keys are weakly generated, poorly protected at rest, or kept in use without a defined lifetime.

**Check.**

1. **Generation:** confirm that keys come from an approved random bit generator (NIST SP 800-90A) inside the validated module.
2. **Storage:** confirm that long-lived signing keys are in a hardware security module (HSM). We recommend FIPS 140-3 Level 3. Without an HSM, confirm that keys are encrypted with AES-256 and that the key-encryption key is stored separately.
3. **Access:** confirm that private key files are readable only by the owning service account (mode 600 or stricter).
4. **Lifetime:** confirm that ML-KEM session keys are ephemeral and that long-lived signing keys have a documented rotation period. We recommend 12 months or less, except for roots of trust.

* **PASS:** All four checks are met.
* **FAIL:** A private key is stored in plaintext, is readable by other accounts, came from an unapproved generator, or has no defined lifetime.

**Fix.** Restrict access immediately. Replace any key that may have been exposed. Then move long-lived keys into an HSM and document the rotation period.

### PQC-01-000080: Certificate chain validation

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | IA-5(2), Public Key-Based Authentication; SC-17, Public Key Infrastructure Certificates | CCI-000185, CCI-001159 |

**Finding.** The system does not correctly validate certificate chains that use ML-DSA, or accepts a parameter set below its profile.

**Check.**

1. Confirm that the validation library recognizes these object identifiers:

| Algorithm | OID | NSS profile | Non-NSS profile |
| --- | --- | --- | --- |
| ML-DSA-44 | `2.16.840.1.101.3.4.3.17` | Reject | Reject |
| ML-DSA-65 | `2.16.840.1.101.3.4.3.18` | Reject | Accept |
| ML-DSA-87 | `2.16.840.1.101.3.4.3.19` | Accept | Accept |

2. Test a valid chain, a chain with a disallowed parameter set at each level, and a malformed chain.

* **PASS:** Valid chains are accepted. Disallowed and malformed chains are rejected, and the reason is logged.
* **FAIL:** A disallowed or malformed chain is accepted, or an unknown algorithm is ignored rather than rejected.

**Fix.** Update the TLS and PKI libraries, enforce the parameter set at every level of the chain, and add the three tests to your release process. Handle classical certificates still in use under the migration plan in PQC-01-000010.

### PQC-01-000090: Cryptographic inventory (CBOM)

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | CM-8, System Component Inventory | CCI-003962 |

**Finding.** The system has no current Cryptography Bill of Materials (CBOM), so its quantum-vulnerable assets are unknown.

**Check.**

Confirm that a CBOM exists, was updated in the last 90 days, and records:

* Cryptographic libraries and modules, with versions
* Certificates, with algorithm, parameter set, location and expiration
* Protocols and negotiated groups
* Symmetric keys, by type and location. **Never record key values.**
* A classification for each entry: `VULNERABLE`, `TRANSITIONAL` or `QUANTUM-SAFE`

Sample at least 10 endpoints or source files and confirm that each appears in the CBOM. Section 5 gives a format and automated checks.

* **PASS:** The CBOM is complete and current, and every sampled item appears in it.
* **FAIL:** The CBOM is missing, older than 90 days, or lacks classifications, or a sampled item is absent.

**Fix.** Generate the CBOM with automated discovery, then review it by hand. Update it with each release and at least every 90 days. Protect it, because it shows an attacker where to look.

### PQC-01-000100: Testing before deployment

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | SA-11, Developer Testing and Evaluation | CCI-003173 |

**Finding.** PQC changes reach production without evidence that the implementation is correct.

**Check.**

Review test evidence for the exact version deployed:

1. Known-answer tests for each PQC algorithm in use, such as NIST ACVP vectors
2. Interoperability with each required peer
3. Rejection of disallowed parameter sets and malformed inputs
4. Performance and message size, because PQC keys and signatures are larger

* **PASS:** All four kinds of evidence exist for the deployed version.
* **FAIL:** Any evidence is missing or belongs to a different version.

**Fix.** Add the tests to the staging pipeline and block release if one fails.

### PQC-01-000110: Logging of cryptographic events

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT III (Low) | AU-12, Audit Record Generation; AU-3, Content of Audit Records | CCI-000169, CCI-000130 |

**Finding.** Key and certificate events are not logged well enough to investigate a problem.

**Check.**

Confirm that key generation, import, rotation and destruction, certificate validation failures, and algorithm downgrades are logged with:

* Time, system and service identity
* Event type and result
* Algorithm and parameter set
* A key identifier. **Never log key material.**

* **PASS:** Each event type produces a complete record in a protected log store.
* **FAIL:** An event type is not logged, a field is missing, or key material appears in a log.

**Fix.** Enable the events and forward them to a store that the originating service cannot change.

### PQC-01-000120: Rollback planning

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT III (Low) | CM-2(3), Retention of Previous Configurations | CCI-000304 |

**Finding.** There is no tested way to recover if a PQC change fails.

**Check.**

1. Confirm that a rollback procedure exists for each PQC deployment.
2. Confirm that it was tested outside production in the last 12 months.
3. Confirm that it does not silently restore a prohibited algorithm. Any temporary use needs an approver and an end date.

* **PASS:** All three checks are met.
* **FAIL:** The procedure is missing or untested, or it restores a prohibited algorithm without approval.

**Fix.** Write the procedure, test it in staging, and record who may approve its use.

---

## 4. AI agent and MCP controls

These supplementary controls apply where AI agents or MCP servers can reach NSS or CUI environments, or can take consequential actions. The requirement to use post-quantum signatures and the time limits are NouchiX recommendations.

**Required signature** in this section means **ML-DSA-87** for the NSS profile, and **ML-DSA-65 or ML-DSA-87** for the non-NSS profile.

### PQC-01-A00010: Agent identity

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | IA-9, Service Identification and Authentication | CCI-002021 |

**Finding.** AI agents share credentials, or authenticate with an identity that cannot be verified.

**Check.**

1. Confirm that each agent has its own identity and key, not one shared with a person or another agent.
2. Confirm that the credential uses the required signature.
3. Confirm that agents and services authenticate each other before exchanging data.
4. Confirm that the key is protected under PQC-01-000070 and that the credential expires within 365 days.

* **PASS:** All four checks are met for every agent.
* **FAIL:** An agent shares a credential, uses an unprotected key, or has a credential that does not expire. A classical-only credential has no accepted migration plan.

**Fix.** Issue a separate credential to each agent and automate renewal and revocation.

### PQC-01-A00020: MCP message signing

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT I (High) | SC-8(1), Cryptographic Protection | CCI-002421 |

**Finding.** MCP messages have no application-layer integrity protection, so a message can be altered or replayed where TLS ends.

**Check.**

1. Confirm that each message that can trigger an action carries the required signature over its full content.
2. Confirm that the signed content includes a unique message ID, an issue time and an expiry of five minutes or less.
3. Send an altered message, an expired message and a repeated message. Confirm that the receiver rejects all three before acting.

MCP does not define a standard signature field, so document the format you use.

* **PASS:** Messages are signed, and all three test messages are rejected.
* **FAIL:** Messages rely on TLS alone, or the receiver acts on any of the three test messages.

**Fix.** Add signing and verification at both ends. Keep recent message IDs long enough to detect replay.

### PQC-01-A00030: Integrity of agent audit records

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | AU-9(3), Cryptographic Protection; AU-10, Non-Repudiation | CCI-001350, CCI-000166 |

**Finding.** Agent actions are not recorded in a way that reveals later tampering.

**Check.**

1. Confirm that each tool call, delegated task and decision to proceed or stop is recorded.
2. Confirm that each record has the agent identity, action, tool, time, result, and the ID of the action that led to it.
3. Confirm that inputs and outputs are recorded or hashed, with secrets and sensitive data removed.
4. Confirm that records are linked by hash and carry the required signature.
5. Alter one record in a test copy and confirm that verification fails.
6. Confirm that the agent cannot change or delete records.

* **PASS:** All six checks are met.
* **FAIL:** Records are unsigned, incomplete, or changeable by the agent, or an altered record passes verification.

**Fix.** Write records to an append-only store controlled by a separate service. A signed record shows what was logged and whether it changed. It does not prove why a model made a decision.

### PQC-01-A00040: Authorization of tool calls

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | AC-3, Access Enforcement | CCI-000213 |

**Finding.** An agent can invoke a tool without a specific, verifiable authorization.

**Check.**

1. Confirm that each consequential tool call needs an authorization token with the required signature.
2. Confirm that the token names the agent, the tool and the allowed parameters, and expires within 15 minutes.
3. Try the token with a different agent, a different tool and after expiry. Confirm that all three attempts fail.
4. Confirm that high-impact actions also need human approval.

* **PASS:** Tokens are correctly scoped, all three attempts fail, and high-impact actions need approval.
* **FAIL:** A tool runs without a token, or accepts one that is expired or meant for something else.

**Fix.** Issue short-lived, scoped tokens from a separate service, and verify them in the tool, not in the agent.

### PQC-01-A00050: MCP server identity

| Severity | NIST SP 800-53 Rev 5 | CCI |
| --- | --- | --- |
| CAT II (Medium) | IA-9, Service Identification and Authentication | CCI-002021 |

**Finding.** Agents connect to MCP servers without verifying who runs them or whether their tools have changed.

**Check.**

1. Confirm that agents connect only to servers in an approved registry.
2. Confirm that each server proves its identity with the required signature.
3. Confirm that the registry records a hash of each approved tool list and description.
4. Change a tool description in a test server and confirm that the agent refuses to use it until it is reviewed.
5. Confirm that the registry is reviewed at least monthly.

* **PASS:** All five checks are met.
* **FAIL:** An agent connects to an unregistered server, or uses a changed tool without review.

**Fix.** Set up a registry with a named owner, block all other servers, and alert when a tool changes.

---

## 5. Building and checking a CBOM

This section supports PQC-01-000090. We use CycloneDX 1.6 because it has fields for cryptographic assets. DISA does not require this format.

### 5.1 Where to look

| Area | Examples |
| --- | --- |
| Code and dependencies | Crypto library calls, vendored code, build files |
| Network | TLS, IPsec, SSH and QUIC settings, and what is actually negotiated |
| Stored data | Database, disk and backup encryption |
| Hardware | HSMs, TPMs, cloud key management services |
| Certificates | Roots, intermediates, end-entity certificates, code signing |
| Identity | Tokens, Kerberos, passkeys |

Use both static scanning and live testing. Static scanning misses what is negotiated at run time, and live testing misses code that did not run.

### 5.2 Classification

| Asset | Classification | Action |
| --- | --- | --- |
| DSA, IKE groups 22 to 24, pairing-based cryptography | `VULNERABLE` | Mitigate immediately |
| ECDH P-256, X25519, ECDSA P-256, Ed25519 (used alone) | `VULNERABLE` | Migrate next |
| RSA, finite-field DH, ECDH and ECDSA with P-384 or P-521 (used alone) | `VULNERABLE` | Migrate by the date that applies to you |
| Standardized hybrid key establishment | `TRANSITIONAL` | Check the parameter set against your profile |
| ML-KEM-768, ML-DSA-65 | `QUANTUM-SAFE` | Acceptable for non-NSS. **Not allowed for NSS** |
| ML-KEM-1024, ML-DSA-87 | `QUANTUM-SAFE` | Acceptable for both profiles |
| AES-256, SHA-384, SHA-512 | `QUANTUM-SAFE` | Keep |

`QUANTUM-SAFE` describes the algorithm. It does not mean that the asset meets the NSS profile.

### 5.3 Example CBOM

The product names are fictional. The custom property `nouchix:pqc:classification` holds the classification.

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-31T00:00:00Z",
    "component": { "type": "application", "name": "example-gateway", "version": "1.0.0" }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/ml-kem-1024",
      "name": "ML-KEM-1024",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "kem",
          "parameterSetIdentifier": "1024",
          "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"],
          "nistQuantumSecurityLevel": 5
        },
        "oid": "2.16.840.1.101.3.4.4.3"
      },
      "properties": [{ "name": "nouchix:pqc:classification", "value": "QUANTUM-SAFE" }]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto/rsa-2048",
      "name": "RSA-2048",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "parameterSetIdentifier": "2048",
          "cryptoFunctions": ["sign", "verify"],
          "nistQuantumSecurityLevel": 0
        }
      },
      "properties": [{ "name": "nouchix:pqc:classification", "value": "VULNERABLE" }]
    }
  ]
}
```

### 5.4 Automated policy check

This Open Policy Agent (OPA) policy uses Rego v1. Pass the CBOM as `input`. Set `data.profile` to `nss` or `non-nss`. Any other value is an error.

```rego
package pqc.cbom

import rego.v1

max_age_ns := ((90 * 24) * 3600) * 1000000000

profiles := {"nss", "non-nss"}

allowed_classes := {"VULNERABLE", "TRANSITIONAL", "QUANTUM-SAFE"}

# Parameter sets that each profile rejects
rejected := {
	"nss": {"MLKEM512", "MLKEM768", "MLDSA44", "MLDSA65"},
	"non-nss": {"MLKEM512", "MLDSA44"},
}

# Ignore case and punctuation, so ML-KEM-768 and X25519MLKEM768 both match
normalize(name) := regex.replace(upper(name), "[^A-Z0-9]", "")

crypto_assets contains c if {
	some c in input.components
	c.type == "cryptographic-asset"
}

classification(c) := v if {
	some p in c.properties
	p.name == "nouchix:pqc:classification"
	v := p.value
}

valid_class(c) if classification(c) in allowed_classes

deny contains "Set data.profile to nss or non-nss" if not data.profile in profiles

deny contains "The CBOM lists no cryptographic assets" if count(crypto_assets) == 0

deny contains msg if {
	some c in crypto_assets
	not valid_class(c)
	msg := sprintf("Missing or invalid classification: %v", [c.name])
}

deny contains msg if {
	some c in crypto_assets
	classification(c) == "VULNERABLE"
	msg := sprintf("Quantum-vulnerable asset: %v", [c.name])
}

deny contains msg if {
	some c in crypto_assets
	some name in rejected[data.profile]
	contains(normalize(c.name), name)
	msg := sprintf("%v is not allowed by the %v profile", [c.name, data.profile])
}

fresh if {
	age := time.now_ns() - time.parse_rfc3339_ns(input.metadata.timestamp)
	age >= 0
	age <= max_age_ns
}

deny contains "The CBOM has no valid date in the last 90 days" if not fresh
```

Run it with:

```bash
echo '{"profile": "nss"}' > profile.json
opa eval --format pretty --data pqc_cbom.rego --data profile.json --input cbom.json 'data.pqc.cbom.deny'
```

An empty result means that no rule was broken. It does not prove that the CBOM is complete.

---

## 6. How to run an assessment

1. **Set the scope.** List the systems, and choose a profile for each one with the AO or risk owner.
2. **Build the inventory** (PQC-01-000090).
3. **Assess each control.** Record PASS, FAIL or NOT APPLICABLE, with evidence and the date.
4. **Prioritize.** Start with the urgent algorithms in Section 1.2, then CAT I findings, then data that must stay secret longest.
5. **Track the work** in a Plan of Action and Milestones (POA&M), with an owner and a date for each finding.
6. **Reassess** after each major change and at least once a year.

### Evidence to keep

| Evidence | Controls |
| --- | --- |
| CBOM and sampling record | 000010, 000090 |
| CMVP certificate numbers and module versions | 000040 |
| Captured TLS or IKE negotiation | 000010, 000030, 000060 |
| Key management and HSM records | 000070 |
| Certificate chain test results | 000020, 000080 |
| Staging and rollback test results | 000100, 000120 |
| Sample log records | 000110 |
| Agent and MCP server registries, and rejected-message tests | A00010 to A00050 |

A PASS here does not grant an authorization, a CMMC certification or a FIPS validation. It is supporting evidence for those processes.

---

## 7. Relationship to KHEPRA

NouchiX develops KHEPRA, a patent-pending attestation framework (U.S. Utility Patent Application No. 19/934,209, filed December 17, 2026; claiming priority to U.S. Provisional App. No. 63/942,886, filed December 17, 2025). Its goal is to produce signed, linked records of agent actions and compliance checks, which relates most closely to PQC-01-A00030.

* You do not need KHEPRA to use this control set.
* This document does not claim that KHEPRA meets all 17 controls. We will publish any such claim separately, with evidence.
* KHEPRA's standards-based signing and key establishment use ML-DSA and ML-KEM. Its symbol-based (Adinkra) key derivation is experimental research. It is not FIPS validated, and no control here relies on it.

---

## 8. References

**U.S. policy and guidance**

* Department of War, [Post Quantum Cryptography Strategy](https://dodcio.defense.gov/Portals/0/Documents/Library/DoW-PQC-Strategy.pdf), April 2026
* NSA, [CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)
* CNSS Policy 15, *Use of Public Standards for Secure Information Sharing*
* NSA, [Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), December 2, 2026
* ODNI, ONCD, NSA, CISA and NIST, [Follow-Up Joint Statement on Post Quantum Cryptography](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography), December 30, 2026
* Executive order, *Securing the Nation Against Advanced Cryptographic Attacks*, June 22, 2026

**NIST standards**

* [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf), Module-Lattice-Based Key-Encapsulation Mechanism Standard, August 2024
* [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf), Module-Lattice-Based Digital Signature Standard, August 2024
* [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), Stateless Hash-Based Digital Signature Standard, August 2024
* [SP 800-53 Rev 5](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf), Security and Privacy Controls, September 2020, with later updates
* [SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf), Recommendation for Stateful Hash-Based Signature Schemes, October 2020
* [SP 800-90A Rev 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final), Random Number Generation Using Deterministic Random Bit Generators, June 2015
* [CMVP validated modules](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules)

**Protocols and formats**

* [RFC 10024](https://www.rfc-editor.org/info/rfc10024), Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3, August 2026
* [RFC 9370](https://www.rfc-editor.org/info/rfc9370), Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2), May 2023
* [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/)

**AI agents and MCP**

* NSA, [Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation](https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf), U/OO/6030316-26, May 2026
* NSA, CISA and partner agencies, [Careful Adoption of Agentic AI Services](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4475134/nsa-joins-the-asds-acsc-and-others-to-release-guidance-on-agentic-artificial-in/), April 30, 2026

---

## Appendix A: Control mapping data

The CCI and NIST SP 800-53 mappings in this document were checked against `pkg/stig/data/CCI_to_NIST53.csv` in this repository. Confirm them against DISA's current CCI list before you use them in an authorization package.

These counts were taken from the repository on December 31, 2026, using a standard CSV parser and excluding header rows:

| File | Data rows |
| --- | --- |
| `STIG_CCI_Map.csv` | 28,173 (19,943 unique STIG rule IDs) |
| `CCI_to_NIST53.csv` | 7,432 |
| `NIST53_to_171.csv` | 163 |
| `NIST53_to_172.csv` | 57 |

Some titles contain line breaks, so counting lines with `wc -l` gives a higher number. To reproduce the counts:

```bash
git clone https://github.com/nouchix/PQC-Khepra-MCP.git
cd PQC-Khepra-MCP/pkg/stig/data
python3 - <<'EOF'
import csv
for name in ("STIG_CCI_Map", "CCI_to_NIST53", "NIST53_to_171", "NIST53_to_172"):
    with open(f"{name}.csv", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))[1:]
    print(name, len(rows), "rows,", len({r[0] for r in rows}), "unique IDs")
EOF
```

---

## Appendix B: What changed in version 1.2

**Corrections that can change an assessment result**

* NSS now requires ML-KEM-1024 and ML-DSA-87. Earlier versions also accepted ML-KEM-768 and ML-DSA-65.
* SLH-DSA is no longer listed as acceptable for NSS.
* Hybrid key establishment is optional. Earlier versions treated ML-KEM on its own as a finding without AO acceptance, and one copy wrongly said that NSA requires hybrids.
* The list of approved libraries is replaced by a CMVP certificate check. liboqs and CIRCL are no longer described as validated.
* Controls 000100, 000110 and 000120 are restored. One earlier copy listed twelve core controls but contained only nine.

**Corrected facts and citations**

* Harvest now, decrypt later applies to encrypted data, not to signatures. The sections on agent identity and audit records now describe forgery risk.
* Policy dates now follow CNSSP 15, the Department of War strategy and the June 2026 executive order. The 2033 row is removed because the strategy it cited does not contain that date.
* RFC 9370 covers IKEv2, not TLS 1.3. RFC 10024 is now cited for TLS 1.3 hybrids.
* The titles and dates of SP 800-53, SP 800-208 and the joint agentic AI guidance are corrected.
* The CCI mappings for controls 000060 to 000090, 000100, 000120, A00010, A00020 and A00050 are corrected. For example, CCI-000069 is about remote access, not inventory.
* The CBOM example now validates against the CycloneDX 1.6 schema, and the Rego policy runs.
* The mapping counts match the data in this repository.

**Removed**

* Claims of being the first or only such control set, and of a FedRAMP or Iron Bank certified mode
* The statement that this document was submitted to DISA
* Government-style classification markings
* Product tiers, pricing and sales material

**Control numbering**

Version 1.0 (`PQC_STIG_Whitepaper_V1.md`) used the same IDs for different controls. This table shows where each one went:

| Version 1.0 ID and topic | Version 1.2 |
| --- | --- |
| 000010 to 000030, algorithms and parameter sets | 000010 to 000030 |
| 000040, hybrid cryptography | 000060 |
| 000050, key storage | 000070 |
| 000060, constant-time implementation | 000040 |
| 000070, certificate chains | 000080 |
| 000080, inventory | 000090 |
| 000090, FIPS 140-3 validation | 000040 |
| 000100, key lifecycle | 000070 |
| 000110, random number generation | 000070 |
| 000120, attestation and audit trail | 000110 and A00030 |
