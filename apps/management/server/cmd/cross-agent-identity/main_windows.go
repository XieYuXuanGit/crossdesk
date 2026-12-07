//go:build windows

// cross-agent-identity is a SYSTEM-only service helper, not a remote-control
// client. One bounded JSON request enters stdin; machine identity state is
// protected under ProgramData. Never invoke it through an unauthenticated IPC.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/identitystore"
	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/managedclient"
	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/tpmidentity"
	"github.com/google/go-attestation/attest"
	"io"
	"os"
	"time"
)

type nativeTPM struct{}

func (nativeTPM) Create() (*managedclient.Evidence, error) {
	e, err := tpmidentity.Create()
	if err != nil {
		return nil, err
	}
	return &managedclient.Evidence{KeyName: e.KeyName, AKBlob: e.AKBlob, EKCertificate: e.EKCertificate, AK: e.AK, Key: e.Key}, nil
}
func (nativeTPM) Destroy(e *managedclient.Evidence) error { return tpmidentity.DeleteOwned(e.KeyName) }
func (nativeTPM) Activate(blob []byte, c attest.EncryptedCredential) ([]byte, error) {
	return tpmidentity.Activate(blob, c)
}
func (nativeTPM) Sign(name string, message []byte) ([]byte, error) {
	return tpmidentity.Sign(name, message)
}

type storedIdentity struct {
	Config managedclient.Config `json:"config"`
	State  managedclient.State  `json:"state"`
}
type request struct {
	Operation     string               `json:"operation"`
	Config        managedclient.Config `json:"config"`
	Token         string               `json:"token"`
	Intermediates [][]byte             `json:"intermediates"`
	PeerKey       string               `json:"peer_key"`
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
	d := json.NewDecoder(io.LimitReader(os.Stdin, 256*1024+1))
	d.DisallowUnknownFields()
	var req request
	if e := d.Decode(&req); e != nil {
		return errors.New("INVALID_REQUEST")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("INVALID_REQUEST")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if req.Operation != "enroll" && req.Operation != "login" {
		return errors.New("UNKNOWN_OPERATION")
	}
	unlock, e := identitystore.Lock()
	if e != nil {
		return e
	}
	defer unlock()
	switch req.Operation {
	case "enroll":
		client, e := managedclient.New(req.Config)
		if e != nil {
			return e
		}
		defer client.Close()
		exists, e := identitystore.Exists()
		if e != nil {
			return errors.New("IDENTITY_STORE_UNAVAILABLE")
		}
		save := func(state managedclient.State) error {
			data, e := json.Marshal(storedIdentity{req.Config, state})
			if e != nil {
				return e
			}
			if e = identitystore.Save(data); e != nil {
				return errors.New("IDENTITY_SAVE_FAILED")
			}
			return nil
		}
		var state *managedclient.State
		if exists {
			data, err := identitystore.Read()
			if err != nil {
				return errors.New("IDENTITY_STORE_UNAVAILABLE")
			}
			var stored storedIdentity
			if json.Unmarshal(data, &stored) != nil || stored.Config != req.Config {
				return errors.New("IDENTITY_DEPLOYMENT_MISMATCH")
			}
			if stored.State.PendingEvidence == nil {
				return errors.New("IDENTITY_ALREADY_CONFIGURED_USE_LOGIN_OR_ADMIN_REBIND")
			}
			state, e = client.ResumeEnrollment(ctx, nativeTPM{}, stored.State, req.Token, req.Intermediates, save)
		} else {
			state, e = client.Enroll(ctx, nativeTPM{}, req.Token, req.Intermediates, save)
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"device_id": state.DeviceID, "generation": state.Generation, "status": "active"})
	case "login":
		data, e := identitystore.Read()
		if e != nil {
			return errors.New("IDENTITY_STORE_UNAVAILABLE")
		}
		var stored storedIdentity
		if json.Unmarshal(data, &stored) != nil {
			return errors.New("INVALID_IDENTITY_STATE")
		}
		client, e := managedclient.New(stored.Config)
		if e != nil {
			return e
		}
		defer client.Close()
		permit, e := client.Login(ctx, nativeTPM{}, stored.State, req.PeerKey)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(permit)
	default:
		return errors.New("UNKNOWN_OPERATION")
	}
}
