package stig

import "time"

// validateNIST800171 validates against NIST 800-171 Rev 2
// Reference: https://csrc.nist.gov/publications/detail/sp/800-171/rev-2/final
func (v *Validator) validateNIST800171(result *ValidationResult) error {
	result.Version = "Rev 2"

	// Automated checks target the 800-171 requirements that are deterministically
	// verifiable at runtime. Requirements involving organizational processes or
	// documentation (e.g., incident response plans) surface as Manual Review Required.
	v.checkNIST171_3_1_1(result)   // 3.1.1: Limit access to authorized users
	v.checkNIST171_3_3_1(result)   // 3.3.1: Create and retain audit logs
	v.checkNIST171_3_5_1(result)   // 3.5.1: Identify system users
	v.checkNIST171_3_13_11(result) // 3.13.11: FIPS-validated cryptography

	return nil
}

func (v *Validator) checkNIST171_3_1_1(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-171:3.1.1",
		Title:       "Limit system access to authorized users",
		Description: "Limit information system access to authorized users, processes acting on behalf of authorized users, or devices (including other information systems)",
		Severity:    SeverityHigh,
		Status:      "Not Assessed",
		Expected:    "Only authorized users have system access",
		Actual:      "Not assessed: no automated user-account audit ran in this check",
		Remediation: "Verify local/domain accounts and disable unauthorized accounts.",
		References: []string{
			"NIST-800-53:AC-2",
			"CMMC:AC.L1-3.1.1",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST171_3_3_1(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-171:3.3.1",
		Title:       "Create and retain system audit logs",
		Description: "Create, protect, and retain information system audit records to the extent needed to enable monitoring, analysis, investigation, and reporting of unlawful, unauthorized, or inappropriate information system activity",
		Severity:    SeverityHigh,
		Status:      "Not Assessed",
		Expected:    "Audit logs created, protected, and retained",
		Actual:      "Not assessed: no automated auditd/event-log check ran in this check",
		Remediation: "Verify audit logging service, retention policy, and integrity protection.",
		References: []string{
			"NIST-800-53:AU-2",
			"CMMC:AU.L2-3.3.1",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST171_3_5_1(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-171:3.5.1",
		Title:       "Identify information system users",
		Description: "Identify information system users, processes acting on behalf of users, or devices",
		Severity:    SeverityHigh,
		Status:      "Not Assessed",
		Expected:    "Unique user identification enforced",
		Actual:      "Not assessed: no automated UID uniqueness check ran in this check",
		Remediation: "Inspect user directory to confirm unique identifiers and no shared accounts.",
		References: []string{
			"NIST-800-53:IA-2",
			"CMMC:IA.L1-3.5.1",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}

func (v *Validator) checkNIST171_3_13_11(result *ValidationResult) {
	finding := Finding{
		ID:          "NIST-800-171:3.13.11",
		Title:       "Employ FIPS-validated cryptography",
		Description: "Employ FIPS-validated cryptography when used to protect the confidentiality of CUI",
		Severity:    SeverityCAT1,
		Status:      "Not Assessed",
		Expected:    "FIPS 140-2/140-3 validated cryptography in use",
		Actual:      "Not assessed: no automated FIPS-mode check ran in this check",
		Remediation: "Inspect OS FIPS mode and active CMVP certificate coverage.",
		References: []string{
			"NIST-800-53:SC-13",
			"CMMC:SC.L2-3.13.11",
			"RHEL-09-611010",
		},
		CheckedAt: time.Now(),
	}
	result.Findings = append(result.Findings, finding)
}
