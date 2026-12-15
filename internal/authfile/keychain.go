package authfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/keychain"
)

// This file bridges the macOS login keychain into the file-shaped auth-file
// model. On macOS, Claude Code keeps its OAuth blob as a generic password and
// only falls back to ~/.claude/.credentials.json when the keychain is
// unreachable, so without the bridge `Backup` snapshots a profile with no
// token and `Restore` swaps files the CLI ignores (issue #98).
//
// The keychain is authoritative and the credentials file is its mirror: every
// existing path that hashes, dedupes, or expiry-checks the file keeps working
// untouched. On a host with no login keychain (non-darwin, an isolated HOME,
// CAAM_KEYCHAIN=0) each helper is inert.

// claudeKeychainPath returns the credentials file the login keychain should be
// bridged to, or "" when the bridge does not apply to this file set.
//
// The item `security` reaches lives in $HOME/Library/Keychains, so it belongs
// to the credentials file under the *current* HOME and to no other. A file set
// pointing somewhere else — a profile-scoped HOME, a fixture — is left to the
// files it names, which is also what makes shallow profiles keep working: they
// run under their own HOME, which has no login keychain.
func claudeKeychainPath(fileSet AuthFileSet) string {
	// Explicit config directories use their own native keychain namespace.
	// The default login item must never be mirrored into that account, even
	// when the override happens to name the legacy ~/.claude directory.
	if fileSet.Tool != "claude" || os.Getenv("CLAUDE_CONFIG_DIR") != "" || !keychain.Enabled() {
		return ""
	}
	credPath := claudeFileSetPath(fileSet, claudeCredentialsFile)
	if credPath == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	if filepath.Clean(credPath) != filepath.Join(home, ".claude", claudeCredentialsFile) {
		return ""
	}
	return credPath
}

// pullClaudeKeychain refreshes the live ~/.claude/.credentials.json mirror
// from the login keychain before a caller reads it.
//
// It returns nil when there is nothing to bridge — no keychain, no item, or a
// file set that does not register the credentials file — and a descriptive
// error only when the keychain refused access or the mirror could not be
// written. Callers that merely inspect state ignore the error; the ones that
// capture or hand over credentials surface it.
func pullClaudeKeychain(fileSet AuthFileSet) error {
	credPath := claudeKeychainPath(fileSet)
	if credPath == "" {
		return nil
	}
	if _, err := keychain.EnsureMirror(credPath); err != nil {
		if errors.Is(err, keychain.ErrNoKeychain) || errors.Is(err, keychain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("read Claude credentials from the macOS login keychain: %w", err)
	}
	return nil
}

// pushClaudeKeychain checks Restore's final publication postcondition. The
// recoverable batch now publishes the item itself; a second write here could
// overwrite a native rotation after the rollback copies have been released.
func pushClaudeKeychain(fileSet AuthFileSet) error {
	credPath := claudeKeychainPath(fileSet)
	if credPath == "" {
		return nil
	}
	live, err := readRetiredClaudeCredential(credPath)
	if err != nil {
		return err
	}
	current, err := readClaudeKeychainForPublication()
	if errors.Is(err, keychain.ErrNoKeychain) {
		return nil
	}
	if err != nil {
		return err
	}
	if !sameClaudeAuthority(live, current) {
		return fmt.Errorf("Claude keychain or credential changed after publication; left untouched")
	}
	return nil
}

func prepareClaudeKeychainPublication(fileSet AuthFileSet) (*claudeRestoreAuthority, error) {
	path := claudeKeychainPath(fileSet)
	if path == "" {
		return nil, nil
	}
	// The restore batch matches its credential destination against this path,
	// and that destination has its parent symlinks resolved (#120).
	authority, err := prepareClaudeRestoreAuthority(resolveLiveParent(path), readClaudeKeychainForPublication, func(data []byte) error {
		keychain.ForgetMirrors()
		if data == nil {
			return keychain.DeleteClaude()
		}
		return keychain.WriteClaude(data)
	})
	if errors.Is(err, keychain.ErrNoKeychain) {
		// An isolated HOME can use file-backed credentials without a login
		// keychain. Only initial preparation may omit the publication authority.
		keychain.ForgetMirrors()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Restore's subsequent pull must not reuse a status command's cached disk
	// mirror when the authoritative grant rotated since that inspection.
	keychain.ForgetMirrors()
	return authority, nil
}

// A missing item is an available, empty authority that can receive a login.
// Keep an unavailable keychain typed so later checks on a captured authority
// cannot mistake its disappearance for proof that the item is still absent.
func readClaudeKeychainForPublication() ([]byte, error) {
	data, err := keychain.ReadClaude()
	if errors.Is(err, keychain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Claude keychain for credential publication: %w", err)
	}
	return data, nil
}

// Retirement preflight reads, but does not mirror or mutate, the authoritative
// keychain. The callback also detects a native keychain rotation before Apply.
func claudeRetirementMirror(fileSet AuthFileSet, path string) func() ([]byte, error) {
	bridge := claudeKeychainPath(fileSet)
	if bridge == "" || filepath.Clean(bridge) != filepath.Clean(path) {
		return nil
	}
	return func() ([]byte, error) {
		data, err := keychain.ReadClaude()
		if errors.Is(err, keychain.ErrNoKeychain) || errors.Is(err, keychain.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read Claude keychain before credential retirement: %w", err)
		}
		return data, nil
	}
}

// clearClaudeKeychain removes the Claude item as part of a logout.
func clearClaudeKeychain(fileSet AuthFileSet) error {
	if claudeKeychainPath(fileSet) == "" {
		return nil
	}
	if err := keychain.DeleteClaude(); err != nil {
		return fmt.Errorf("remove Claude credentials from the macOS login keychain: %w", err)
	}
	return nil
}

const (
	// AgyTokenFile is the canonical vault filename and legacy on-disk filename
	// for the Antigravity CLI OAuth token.
	AgyTokenFile = "antigravity-oauth-token"
	// AgyUnifiedTokenFile is the file-backed token filename written by
	// Antigravity CLI's unified Google OAuth flow (when AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
	// or on Linux without a keyring).
	AgyUnifiedTokenFile = "antigravity-oauth-token-unified"
	// AgyUnifiedTokenSessionFile is the 0-byte marker file alongside
	// AgyUnifiedTokenFile that tells file-backed agy to read the unified slot.
	AgyUnifiedTokenSessionFile = "antigravity-oauth-token-unified-session"

	agyTokenFile = AgyTokenFile
)

// IsAgyTokenFilename reports whether name is either the canonical/legacy or
// unified Antigravity OAuth token filename.
func IsAgyTokenFilename(name string) bool {
	return name == AgyTokenFile || name == AgyUnifiedTokenFile
}

// ResolveAgyTokenPath returns the active file-backed Antigravity OAuth token
// path under antigravityDir. When both antigravity-oauth-token-unified-session
// and antigravity-oauth-token-unified exist as regular files, agy reads the
// unified slot; otherwise it falls back to legacy antigravity-oauth-token.
func ResolveAgyTokenPath(antigravityDir string) string {
	sessionPath := filepath.Join(antigravityDir, AgyUnifiedTokenSessionFile)
	unifiedPath := filepath.Join(antigravityDir, AgyUnifiedTokenFile)
	if fileExists(sessionPath) && fileExists(unifiedPath) {
		return unifiedPath
	}
	return filepath.Join(antigravityDir, AgyTokenFile)
}

// writeAgyFileTokenWithGuard publishes data to the appropriate file-backed agy
// slot (unified + session marker when data carries "unified": true, otherwise
// legacy) while preserving atomic slot switching and clearing the inactive slot.
func writeAgyFileTokenWithGuard(legacyPath string, data []byte, guard func() error) error {
	dir := filepath.Dir(legacyPath)
	unifiedPath := filepath.Join(dir, AgyUnifiedTokenFile)
	sessionPath := filepath.Join(dir, AgyUnifiedTokenSessionFile)
	if keychain.IsUnifiedAgyPayload(data) {
		if err := writeSwitchFileWithGuard(unifiedPath, data, false, guard); err != nil {
			return err
		}
		if err := writeSwitchFile(sessionPath, nil, false); err != nil {
			return err
		}
		if err := os.Remove(legacyPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := writeSwitchFileWithGuard(legacyPath, data, false, guard); err != nil {
		return err
	}
	if err := os.Remove(sessionPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(unifiedPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// removeAgyFileTokens deletes both legacy and unified file-backed agy token
// artifacts (including the unified session marker).
func removeAgyFileTokens(legacyPath string) error {
	dir := filepath.Dir(legacyPath)
	for _, path := range []string{
		legacyPath,
		filepath.Join(dir, AgyUnifiedTokenFile),
		filepath.Join(dir, AgyUnifiedTokenSessionFile),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

// agyKeychainPath returns the Antigravity token path the macOS login keychain
// should be bridged to, or "" when the bridge does not apply (issue #140).
// Explicit homes and forced file storage must never mirror the host item.
func agyKeychainPath(fileSet AuthFileSet) string {
	if fileSet.Tool != "agy" || !keychain.AgyEnabled() {
		return ""
	}
	var tokenPath string
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == agyTokenFile {
			tokenPath = spec.Path
			break
		}
	}
	if tokenPath == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	if filepath.Clean(tokenPath) != filepath.Join(home, ".gemini", "antigravity-cli", agyTokenFile) {
		return ""
	}
	return tokenPath
}

// pullAgyKeychain refreshes the live ~/.gemini/antigravity-cli/antigravity-oauth-token
// mirror from the macOS login keychain before file-based reads.
func pullAgyKeychain(fileSet AuthFileSet) error {
	tokenPath := agyKeychainPath(fileSet)
	if tokenPath == "" {
		return nil
	}
	if _, err := keychain.EnsureAgyMirror(tokenPath); err != nil {
		if errors.Is(err, keychain.ErrNoKeychain) || errors.Is(err, keychain.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("read Antigravity credentials from the macOS login keychain: %w", err)
	}
	return nil
}

// pushAgyKeychain writes the restored antigravity-oauth-token back into the
// macOS login keychain so desktop agy uses the activated profile (issue #140).
func pushAgyKeychain(fileSet AuthFileSet) error {
	tokenPath := agyKeychainPath(fileSet)
	if tokenPath == "" {
		return nil
	}
	if !fileExists(tokenPath) {
		return nil
	}
	if err := keychain.PushAgyMirror(tokenPath); err != nil {
		if errors.Is(err, keychain.ErrNoKeychain) {
			return nil
		}
		return fmt.Errorf("write Antigravity credentials to the macOS login keychain: %w", err)
	}
	return nil
}

// clearAgyKeychain removes the Antigravity item from the login keychain on logout.
func clearAgyKeychain(fileSet AuthFileSet) error {
	if agyKeychainPath(fileSet) == "" {
		return nil
	}
	if err := keychain.DeleteAgy(); err != nil {
		return fmt.Errorf("remove Antigravity credentials from the macOS login keychain: %w", err)
	}
	return nil
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
