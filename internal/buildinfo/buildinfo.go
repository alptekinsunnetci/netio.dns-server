// Package buildinfo holds the application name and version.
package buildinfo

// Name is the product name used in banners, user agents and the UI.
const Name = "netio.dns-server"

// Version is set at build time via
//
//	-ldflags "-X netio.dns-server/internal/buildinfo.Version=v1.2.3"
var Version = "v0.2.0"

// UserAgent returns the HTTP User-Agent used for outbound requests.
func UserAgent() string { return Name + "/" + Version }
