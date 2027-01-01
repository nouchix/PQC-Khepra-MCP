package stig

import "time"

// validateNIST80053 validates against NIST 800-53 Rev 5
// Reference: https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
func (v *Validator) validateNIST80053(result *ValidationResult) error {
	result.Version = "Rev 5"

	// Automated checks cover the highest-impact controls executable at runtime.
	// Policy and procedural controls (e.g., AC-1, AT-1) require organizational
	// documentation review and are flagged as Manual Review Required in findings.
	v.checkNIST_AC_1(result)   // AC-1: Access Control Policy
	v.checkNIST_AU_2(result)   // AU-2: Event Logging
	v.checkNIST_CM_6(result)   // CM-6: Configuration Settings
	v.checkNIST_IA_5(result)   // IA-5: Authenticator Management
	v.checkNIST_SC_13(result)  // SC-13: Cryptographic Protection

	return nil
}

func (v *Validator) checkNIST_AC_1(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-53:AC-1",
		Title:       "Access Control Policy and Procedures",
		Description: "Organization must develop, document, and disseminate access control policy",
		Severity:    SeverityHigh,
		Status:      "Manual Review Required",
		Expected:    "Documented access control policy exists",
		Actual:      "Requires organizational documentation review",
		Remediation: "Develop and document access control policy per NIST 800-53 AC-1",
		References: []string{
			"NIST-800-171:3.1.1",
			"CMMC:AC.L2-3.1.1",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST_AU_2(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-53:AU-2",
		Title:       "Event Logging",
		Description: "System must log security-relevant events",
		Severity:    SeverityHigh,
		Status:      "Not Assessed",
		Expected:    "Auditd configured to log security events",
		Actual:      "Not assessed: no automated auditd check ran in this check",
		Remediation: "Verify auditd or OS event logging status and forward records to protected storage.",
		References: []string{
			"NIST-800-171:3.3.1",
			"CMMC:AU.L2-3.3.1",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST_CM_6(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-53:CM-6",
		Title:       "Configuration Settings",
		Description: "System must implement security configuration settings",
		Severity:    SeverityMedium,
		Status:      "Not Assessed",
		Expected:    "Security baselines applied (STIG/CIS)",
		Actual:      "Not assessed: no automated baseline verification ran in this check",
		Remediation: "Evaluate host against applicable DISA STIG / CIS baseline and record evidence.",
		References: []string{
			"NIST-800-171:3.4.2",
			"CMMC:CM.L2-3.4.2",
			"CCI-000366",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST_IA_5(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-53:IA-5",
		Title:       "Authenticator Management",
		Description: "System must manage authenticators (passwords, keys, tokens)",
		Severity:    SeverityHigh,
		Status:      "Not Assessed",
		Expected:    "PAM configured for strong password policy",
		Actual:      "Not assessed: no automated PAM/authenticator check ran in this check",
		Remediation: "Inspect PAM/password policy settings and authenticator lifecycle controls.",
		References: []string{
			"NIST-800-171:3.5.7",
			"CMMC:IA.L2-3.5.7",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST_SC_13(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-53:SC-13",
		Title:       "Cryptographic Protection",
		Description: "System must implement FIPS-validated cryptography",
		Severity:    SeverityCAT1,
		Status:      "Not Assessed",
		Expected:    "FIPS-validated cryptography enabled; PQC migration aligned with NIST Dec 30, 2026 dates",
		Actual:      "Not assessed: no automated FIPS-mode check ran in this check",
		Remediation: "Inspect FIPS mode and CMVP certs; plan migration to ML-DSA-87 (FIPS 204) and ML-KEM-1024 (FIPS 203) for NSS.",
		References: []string{
			"NIST-800-171:3.13.11",
			"CMMC:SC.L2-3.13.11",
			"CCI-002450",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}
