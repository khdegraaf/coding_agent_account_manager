package keychain_test

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

const sampleAgyBlob = `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN"}`

func TestDecodeGoKeyringSecret(t *testing.T) {
	b64 := "go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(sampleAgyBlob))
	hexB64 := hex.EncodeToString([]byte(b64))
	hexJSON := hex.EncodeToString([]byte(sampleAgyBlob))

	for _, tc := range []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "go-keyring base64 JSON", raw: b64, want: sampleAgyBlob},
		{name: "hex-wrapped go-keyring base64 JSON", raw: hexB64, want: sampleAgyBlob},
		{name: "hex-wrapped raw JSON", raw: hexJSON, want: sampleAgyBlob},
		{name: "plain JSON", raw: sampleAgyBlob, want: sampleAgyBlob},
		{name: "opaque string", raw: "synthetic-opaque-token", want: "synthetic-opaque-token"},
		{name: "empty", raw: "", wantErr: true},
		{name: "invalid base64", raw: "go-keyring-base64:!!!not-base64!!!", wantErr: true},
		{name: "empty decoded base64", raw: "go-keyring-base64:", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := keychain.DecodeGoKeyringSecret([]byte(tc.raw))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("DecodeGoKeyringSecret(%q) = %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeGoKeyringSecret(%q): %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Fatalf("DecodeGoKeyringSecret() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAgyKeychainRoundTrip(t *testing.T) {
	items := testutil.FakeKeychain(t)

	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("ReadAgy() on empty keychain = %v, want ErrNotFound", err)
	}
	if err := keychain.WriteAgy([]byte(sampleAgyBlob)); err != nil {
		t.Fatalf("WriteAgy(): %v", err)
	}
	stored, ok := testutil.FakeKeychainRead(t, items, keychain.AgyService)
	if !ok || !strings.HasPrefix(stored, "go-keyring-base64:") {
		t.Fatalf("stored keychain item = %q (present=%v), want go-keyring-base64: prefix", stored, ok)
	}
	got, err := keychain.ReadAgy()
	if err != nil {
		t.Fatalf("ReadAgy(): %v", err)
	}
	if string(got) != sampleAgyBlob {
		t.Fatalf("ReadAgy() = %q, want %q", got, sampleAgyBlob)
	}

	tokenPath := filepath.Join(t.TempDir(), ".gemini", "antigravity-cli", "antigravity-oauth-token")
	wrote, err := keychain.EnsureAgyMirror(tokenPath)
	if err != nil || !wrote {
		t.Fatalf("EnsureAgyMirror() = (%v, %v), want (true, nil)", wrote, err)
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil || string(data) != sampleAgyBlob {
		t.Fatalf("mirror = %q (err=%v), want %q", data, err, sampleAgyBlob)
	}

	updated := `{"auth_method":"oauth","token":"SYNTHETIC-AGY-TOKEN-2"}`
	if err := os.WriteFile(tokenPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keychain.PushAgyMirror(tokenPath); err != nil {
		t.Fatalf("PushAgyMirror(): %v", err)
	}
	got, err = keychain.ReadAgy()
	if err != nil || string(got) != updated {
		t.Fatalf("ReadAgy() after PushAgyMirror = (%q, %v), want %q", got, err, updated)
	}

	if err := keychain.DeleteAgy(); err != nil {
		t.Fatalf("DeleteAgy(): %v", err)
	}
	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrNotFound) {
		t.Fatalf("ReadAgy() after DeleteAgy = %v, want ErrNotFound", err)
	}
}

func TestAgyKeychainInteractionWithoutDiagnostic(t *testing.T) {
	testutil.FakeKeychain(t)
	bin := filepath.Join(t.TempDir(), "security")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 36\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAAM_KEYCHAIN_BIN", bin)
	_, err := keychain.ReadAgy()
	if !errors.Is(err, keychain.ErrDenied) {
		t.Fatalf("exit 36 reported %v, want ErrDenied", err)
	}
	for _, hint := range []string{"SSH", "CAAM_KEYCHAIN=0", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1"} {
		if !strings.Contains(err.Error(), hint) {
			t.Errorf("missing %q in interaction error", hint)
		}
	}
}

func TestAgyKeychainRejectsInvalidAndLocked(t *testing.T) {
	items := testutil.FakeKeychain(t)

	if err := keychain.WriteAgy([]byte(`{"broken":`)); err == nil {
		t.Fatal("WriteAgy accepted malformed JSON")
	}
	if err := keychain.WriteAgy([]byte("   ")); err == nil {
		t.Fatal("WriteAgy accepted blank payload")
	}

	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, "go-keyring-base64:"+base64.StdEncoding.EncodeToString([]byte(`{"broken":`)))
	if _, err := keychain.ReadAgy(); err == nil {
		t.Fatal("ReadAgy accepted malformed JSON payload")
	}

	t.Setenv("CAAM_FAKE_KEYCHAIN_LOCKED", "1")
	if _, err := keychain.ReadAgy(); !errors.Is(err, keychain.ErrDenied) {
		t.Fatalf("ReadAgy against locked keychain = %v, want ErrDenied", err)
	}
}

func TestAgyUnifiedKeychainRoundTripAndSlotSwitching(t *testing.T) {
	items := testutil.FakeKeychain(t)
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("GEMINI_HOME", "")

	unifiedA := `{"auth_method":"consumer","unified":true,"id_token_email":"a@example.com","token":{"access_token":"SYNTHETIC-U-A","refresh_token":"SYNTHETIC-R-A"}}`
	unifiedB := `{"auth_method":"consumer","unified":true,"id_token_email":"b@example.com","token":{"access_token":"SYNTHETIC-U-B","refresh_token":"SYNTHETIC-R-B"}}`
	legacy := `{"auth_method":"oauth","token":"SYNTHETIC-LEGACY"}`

	// Seed BOTH legacy and unified items, with the unified session marker present:
	// ReadAgyWithAccount must select the active unified slot over the stale legacy slot.
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, string(keychain.EncodeGoKeyringSecret([]byte(legacy))))
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyUnifiedAccount, string(keychain.EncodeGoKeyringSecret([]byte(unifiedA))))
	sessionFlag := filepath.Join(home, ".gemini", keychain.AgyUnifiedSessionFlag)
	if err := os.WriteFile(sessionFlag, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	acct, got, err := keychain.ReadAgyWithAccount()
	if err != nil || acct != keychain.AgyUnifiedAccount || string(got) != unifiedA {
		t.Fatalf("ReadAgyWithAccount() = (%q, %q, %v), want (%q, %q, nil)", acct, got, err, keychain.AgyUnifiedAccount, unifiedA)
	}

	// WriteAgy with a unified payload updates antigravity-unified, keeps the session
	// marker, and removes any stale legacy antigravity item.
	if err := keychain.WriteAgy([]byte(unifiedB)); err != nil {
		t.Fatalf("WriteAgy(unifiedB): %v", err)
	}
	if _, ok := testutil.FakeKeychainReadAccount(t, items, keychain.AgyService, keychain.AgyAccount); ok {
		t.Fatal("WriteAgy(unified) left stale legacy antigravity item in keychain")
	}
	if _, ok := testutil.FakeKeychainReadAccount(t, items, keychain.AgyService, keychain.AgyUnifiedAccount); !ok {
		t.Fatal("WriteAgy(unified) did not write antigravity-unified item")
	}
	if st, err := os.Stat(sessionFlag); err != nil || st.IsDir() {
		t.Fatalf("WriteAgy(unified) missing session marker %s: %v", sessionFlag, err)
	}
	acct, got, err = keychain.ReadAgyWithAccount()
	if err != nil || acct != keychain.AgyUnifiedAccount || string(got) != unifiedB {
		t.Fatalf("ReadAgyWithAccount() after unified write = (%q, %q, %v)", acct, got, err)
	}

	// Fallback: even if the session marker is absent, ReadAgyWithAccount still finds
	// antigravity-unified when legacy antigravity is missing.
	if err := os.Remove(sessionFlag); err != nil {
		t.Fatal(err)
	}
	acct, got, err = keychain.ReadAgyWithAccount()
	if err != nil || acct != keychain.AgyUnifiedAccount || string(got) != unifiedB {
		t.Fatalf("ReadAgyWithAccount() fallback = (%q, %q, %v), want unified", acct, got, err)
	}

	// Switching back to a legacy payload writes antigravity, deletes antigravity-unified,
	// and ensures the unified session marker is absent.
	if err := os.WriteFile(sessionFlag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keychain.WriteAgy([]byte(legacy)); err != nil {
		t.Fatalf("WriteAgy(legacy): %v", err)
	}
	if _, ok := testutil.FakeKeychainReadAccount(t, items, keychain.AgyService, keychain.AgyUnifiedAccount); ok {
		t.Fatal("WriteAgy(legacy) left stale antigravity-unified item in keychain")
	}
	if _, err := os.Stat(sessionFlag); !os.IsNotExist(err) {
		t.Fatalf("WriteAgy(legacy) left unified session marker behind: %v", err)
	}
	acct, got, err = keychain.ReadAgyWithAccount()
	if err != nil || acct != keychain.AgyAccount || string(got) != legacy {
		t.Fatalf("ReadAgyWithAccount() after legacy write = (%q, %q, %v)", acct, got, err)
	}

	// DeleteAgy clears both slots and the session marker.
	if err := keychain.WriteAgy([]byte(unifiedA)); err != nil {
		t.Fatal(err)
	}
	testutil.FakeKeychainStore(t, items, keychain.AgyService, keychain.AgyAccount, string(keychain.EncodeGoKeyringSecret([]byte(legacy))))
	if err := keychain.DeleteAgy(); err != nil {
		t.Fatalf("DeleteAgy(): %v", err)
	}
	if _, ok := testutil.FakeKeychainReadAccount(t, items, keychain.AgyService, keychain.AgyUnifiedAccount); ok {
		t.Fatal("DeleteAgy() left antigravity-unified in keychain")
	}
	if _, ok := testutil.FakeKeychainReadAccount(t, items, keychain.AgyService, keychain.AgyAccount); ok {
		t.Fatal("DeleteAgy() left legacy antigravity in keychain")
	}
	if _, err := os.Stat(sessionFlag); !os.IsNotExist(err) {
		t.Fatalf("DeleteAgy() left session marker behind: %v", err)
	}
}
