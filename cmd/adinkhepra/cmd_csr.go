package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/nouchix/PQC-Khepra-MCP/pkg/adinkra"
)

func csrCmd(args []string) {
	fs := flag.NewFlagSet("csr", flag.ExitOnError)
	cn := fs.String("cn", "", "Common Name (CN) for the certificate (Required)")
	org := fs.String("org", "SouHimBou.AI", "Organization Name")
	out := fs.String("out", "agent", "Output filename prefix (default: agent)")
	pass := fs.String("pass", "", "Passphrase for the encrypted .khepra backup (Required)")
	fs.Parse(args)

	if *cn == "" {
		fmt.Println("Error: --cn (Common Name) is required")
		printCSRUsage()
		return
	}

	// Password check
	passphrase := *pass
	if passphrase == "" {
		fmt.Println("Error: --pass is required. It encrypts the backup of the private key.")
		printCSRUsage()
		os.Exit(2)
	}

	fmt.Println("🛡️  Generating Khepra Hybrid Key Pair...")
	// 1. Generate Hybrid Key
	// We use 'Fawohodie' (Independence) for client certificates (FIG. 10 - Privilege Management).
	keyPair, err := adinkra.GenerateHybridKeyPair("client-cert", "Fawohodie", 12)
	if err != nil {
		fatal("failed to generate hybrid key", err)
	}

	// 2. Generate CSR (signed with ML-DSA-87)
	csrPEM, err := adinkra.GenerateCSR(keyPair, *cn, *org)
	if err != nil {
		fatal("failed to generate CSR", err)
	}

	// 3. Export Private Key (ML-DSA-87, PKCS #8)
	keyPEM, err := adinkra.ExportSigningKeyPEM(keyPair)
	if err != nil {
		fatal("failed to export private key", err)
	}

	// 4. Generate Encrypted Backup (.khepra)
	fmt.Println("🔒 Encrypting Backup Artifact (Argon2id + AES-256-GCM)...")
	backup, err := adinkra.EncryptBackup(keyPair, passphrase)
	if err != nil {
		fatal("failed to encrypt backup", err)
	}
	backupHelpers, _ := json.MarshalIndent(backup, "", "  ")

	// 5. Save Artifacts
	csrFile := *out + ".csr"
	keyFile := *out + ".key"
	backupFile := *out + ".khepra"

	// Write CSR
	if err := os.WriteFile(csrFile, csrPEM, 0644); err != nil {
		fatal("failed to write CSR file", err)
	}

	// Write Key
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		fatal("failed to write Key file", err)
	}

	// Write Backup
	if err := os.WriteFile(backupFile, backupHelpers, 0644); err != nil {
		fatal("failed to write Backup file", err)
	}

	fmt.Printf("[CSR] Successfully generated artifacts:\n")
	fmt.Printf("   1. CSR Request:   %s (Send this to your certificate authority)\n", csrFile)
	fmt.Printf("   2. Private Key:   %s (Keep this secret)\n", keyFile)
	fmt.Printf("   3. Secure Backup: %s (Safe for Cloud Storage)\n", backupFile)
	fmt.Println()
	fmt.Println("The request uses ML-DSA-87. Ask your certificate authority whether it accepts ML-DSA before you send it.")
}

func printCSRUsage() {
	fmt.Println(`adinkhepra csr - Generate an ML-DSA-87 certificate request and an encrypted backup

Usage:
  adinkhepra csr --cn <name> [--org <org>] [--out <filename>] --pass <password>

Examples:
  adinkhepra csr --cn "SouHimBou Admin" --pass "CorrectHorseBatteryStaple"
  adinkhepra csr --cn "Khepra Agent 001" --out agent_01 --pass "CorrectHorseBatteryStaple"`)
}
