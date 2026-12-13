package version

// These values are overridden at build time with -ldflags.
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns the user-facing version string.
func String() string {
	if Commit == "" || Commit == "unknown" {
		return Version
	}
	return Version + "+" + Commit
}
