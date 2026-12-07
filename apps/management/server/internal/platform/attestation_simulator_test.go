//go:build tpmsim && cgo

package platform

// This uses a simulator and a test-only CA entirely inside the test process.
// The production server has no API or flag to enable either of them.
import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm-tools/simulator"
	"math/big"
	"testing"
	"time"
)

type simulatedChannel struct{ *simulator.Simulator }

func (c simulatedChannel) MeasurementLog() ([]byte, error) { return nil, nil }
func TestSimulatedTPMEnrollmentProof(t *testing.T) {
	s := fixture(t)
	_, session := newUser(t, s, "alice")
	id, token := newDevice(t, s, session)
	sim, e := simulator.Get()
	if e != nil {
		t.Fatal(e)
	}
	hardware, e := attest.OpenTPM(&attest.OpenConfig{CommandChannel: simulatedChannel{sim}})
	if e != nil {
		sim.Close()
		t.Fatal(e)
	}
	defer hardware.Close()
	eks, e := hardware.EKs()
	if e != nil || len(eks) == 0 {
		t.Fatal("no simulated EK", e)
	}
	caKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TEST ONLY EK ROOT"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	ekTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "TEST ONLY ENDORSEMENT"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{2, 23, 133, 8, 1}}}
	ekDER, e := x509.CreateCertificate(rand.Reader, ekTemplate, ca, eks[0].Public, caKey)
	if e != nil {
		t.Fatal(e)
	}
	ak, e := hardware.NewAK(&attest.AKConfig{Algorithm: attest.RSA})
	if e != nil {
		t.Fatal(e)
	}
	defer ak.Close(hardware)
	key, e := hardware.NewKey(ak, &attest.KeyConfig{Algorithm: attest.RSA, Size: 2048})
	if e != nil {
		t.Fatal(e)
	}
	defer key.Close()
	evidence := enrollmentEvidence{Token: token, EKCertificate: ekDER, AK: ak.AttestationParameters(), Key: key.CertificationParameters()}
	s.cfg.EKRoots = x509.NewCertPool()
	out := mustCall(t, s, "POST", "/api/agent/enroll/start", "", evidence, 400)
	if out["error"] != "UNTRUSTED_EK" {
		t.Fatal("untrusted certificate accepted", out["error"])
	}
	s.cfg.EKRoots.AddCert(ca)
	start := mustCall(t, s, "POST", "/api/agent/enroll/start", "", evidence, 200)
	var encrypted attest.EncryptedCredential
	b, _ := json.Marshal(start["encrypted_credential"])
	if e = json.Unmarshal(b, &encrypted); e != nil {
		t.Fatal(e)
	}
	secret, e := ak.ActivateCredentialWithEK(hardware, encrypted, eks[0])
	if e != nil {
		t.Fatal(e)
	}
	finish := map[string]any{"challenge_id": start["challenge_id"], "secret": secret}
	result := mustCall(t, s, "POST", "/api/agent/enroll/finish", "", finish, 200)
	if result["device_id"] != id {
		t.Fatal("wrong binding")
	}
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", finish, 401)
	// The same signed evidence no longer authorizes the consumed enrollment link.
	mustCall(t, s, "POST", "/api/agent/enroll/start", "", evidence, 404)
	_, otherToken := newDevice(t, s, session)
	evidence.Token = otherToken
	evidence.Key.CreateSignature = append([]byte(nil), evidence.Key.CreateSignature...)
	evidence.Key.CreateSignature[len(evidence.Key.CreateSignature)-1] ^= 1
	out = mustCall(t, s, "POST", "/api/agent/enroll/start", "", evidence, 400)
	if out["error"] != "INVALID_DEVICE_KEY_PROOF" {
		t.Fatal(out["error"])
	}
}
