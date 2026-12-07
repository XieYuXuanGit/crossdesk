//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/tpmidentity"
	"github.com/google/go-attestation/attest"
	"io"
	"os"
)

type request struct {
	Operation  string                     `json:"operation"`
	KeyName    string                     `json:"key_name"`
	AKBlob     []byte                     `json:"ak_blob"`
	Credential attest.EncryptedCredential `json:"encrypted_credential"`
	Message    []byte                     `json:"message"`
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	if e := tpmidentity.RequireSystem(); e != nil {
		return e
	}
	d := json.NewDecoder(io.LimitReader(os.Stdin, 256*1024))
	d.DisallowUnknownFields()
	var r request
	if e := d.Decode(&r); e != nil {
		return fmt.Errorf("invalid request")
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("extra input")
	}
	switch r.Operation {
	case "create":
		evidence, e := tpmidentity.Create()
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(evidence)
	case "activate":
		secret, e := tpmidentity.Activate(r.AKBlob, r.Credential)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string][]byte{"secret": secret})
	case "sign":
		signature, e := tpmidentity.Sign(r.KeyName, r.Message)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string][]byte{"signature": signature})
	default:
		return fmt.Errorf("unknown operation")
	}
}
