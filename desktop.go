package main

import (
	"fmt"
	"os/exec"
	"runtime"
)

// ============================================================================
// DESKTOP APP LAUNCHER
// ============================================================================

const profileName = "SipCeo"

func launchDesktop(port string) {
	url := fmt.Sprintf("http://localhost:%s", port)

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}

	if err := cmd.Start(); err != nil {
		fmt.Printf("[!] Could not open browser: %v\n", err)
		fmt.Printf("[*] Open manually: %s\n", url)
	}
}
