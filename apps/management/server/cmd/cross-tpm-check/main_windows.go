//go:build windows

// cross-tpm-check inspects TPM availability and public endorsement certificates.
// It does not activate a device, create keys, clear TPM, or change Windows policy.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/google/go-attestation/attest"
	"os"
)

func main() {
	report := map[string]any{"platform": "windows", "tpm_present": false, "trusted": false, "note": "Trust requires server-side EK chain validation and challenge-response; this check alone is not attestation."}
	t, e := attest.OpenTPM(nil)
	if e != nil {
		report["error"] = "TPM_UNAVAILABLE"
		json.NewEncoder(os.Stdout).Encode(report)
		os.Exit(1)
	}
	defer t.Close()
	report["tpm_present"] = true
	info, e := t.Info()
	if e != nil {
		report["error"] = "TPM_INFO_UNAVAILABLE"
		json.NewEncoder(os.Stdout).Encode(report)
		os.Exit(1)
	}
	report["manufacturer"] = info.Manufacturer.String()
	eks, e := t.EKs()
	if e != nil {
		report["error"] = "EK_UNAVAILABLE"
		json.NewEncoder(os.Stdout).Encode(report)
		os.Exit(1)
	}
	certificates := []map[string]string{}
	for _, ek := range eks {
		if ek.Certificate != nil {
			sum := sha256.Sum256(ek.Certificate.Raw)
			certificates = append(certificates, map[string]string{"issuer": ek.Certificate.Issuer.String(), "sha256": hex.EncodeToString(sum[:])})
		}
	}
	report["ek_certificates"] = certificates
	if len(certificates) == 0 {
		report["error"] = "EK_CERTIFICATE_MISSING"
	}
	json.NewEncoder(os.Stdout).Encode(report)
	if len(certificates) == 0 {
		os.Exit(1)
	}
}
