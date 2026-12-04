module shenv

go 1.26.0

// Pinned to a patched Go release: the stdlib is compiled into the shipped binaries,
// so the toolchain that builds a release — not just the `go` directive — decides
// which advisories users carry. CI reads this line via go-version-file.
toolchain go1.27.4

require (
	filippo.io/age v1.4.0
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	golang.org/x/text v0.44.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/godbus/dbus/v5 v5.2.4 // indirect
	golang.org/x/crypto v0.59.0 // indirect
)
