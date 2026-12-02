package main

// ============================================================================
// LICENSE SYSTEM (XTOOLZ)
// ============================================================================

const productSlug = "sipceo"

// License validation placeholder — reuse XTOOLZ system from SmtpCeo
// The actual license checking logic connects to the XTOOLZ API
// to verify the license key provided by the user.

type LicenseInfo struct {
	Valid     bool   `json:"valid"`
	Key       string `json:"key"`
	Plan      string `json:"plan"`
	ExpiresAt string `json:"expires_at"`
}

var currentLicense = LicenseInfo{
	Valid: true,
	Plan:  "dev",
}

func checkLicense(key string) *LicenseInfo {
	// In development mode, always return valid
	// Production: validate against XTOOLZ API
	return &currentLicense
}

func isLicensed() bool {
	return currentLicense.Valid
}
