// Package paths locates agentkey's data folder and socket.
//
// The data folder holds one folder per identity, the daemon's pid file and its socket:
//
//	macOS    ~/Library/Application Support/agentkey
//	Linux    $XDG_DATA_HOME/agentkey, else ~/.local/share/agentkey
//	Windows  %LOCALAPPDATA%\agentkey
//
// AGENTKEY_HOME overrides it (tests, several installs side by side).
package paths

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// DataDir is agentkey's data folder.
func DataDir() (string, error) {
	if d := os.Getenv("AGENTKEY_HOME"); d != "" {
		return filepath.Abs(d)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "agentkey"), nil
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return filepath.Join(d, "agentkey"), nil
		}
		return "", errors.New("LOCALAPPDATA is not set")
	default:
		if d := os.Getenv("XDG_DATA_HOME"); d != "" {
			return filepath.Join(d, "agentkey"), nil
		}
		return filepath.Join(home, ".local", "share", "agentkey"), nil
	}
}

// Socket is the daemon's API socket in data dir d.
func Socket(d string) string { return filepath.Join(d, "agentkeyd.sock") }

// PIDFile names the running daemon's process.
func PIDFile(d string) string { return filepath.Join(d, "agentkeyd.pid") }

// AdminToken is the token the daemon writes at start for the local CLI: it reads
// identity details (never signs).
func AdminToken(d string) string { return filepath.Join(d, "admin.token") }

// Log is the daemon's log when started in the background.
func Log(d string) string { return filepath.Join(d, "agentkeyd.log") }

// Identities is the folder holding one folder per identity.
func Identities(d string) string { return filepath.Join(d, "identities") }
