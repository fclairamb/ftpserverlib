# Golang FTP Server library

[![Go version](https://img.shields.io/github/go-mod/go-version/fclairamb/ftpserverlib)](https://golang.org/doc/devel/release.html)
[![Release](https://img.shields.io/github/v/release/fclairamb/ftpserverlib)](https://github.com/fclairamb/ftpserverlib/releases/latest)
[![Build](https://github.com/fclairamb/ftpserverlib/workflows/Build/badge.svg)](https://github.com/fclairamb/ftpserverlib/actions/workflows/build.yml)
[![codecov](https://codecov.io/gh/fclairamb/ftpserverlib/branch/main/graph/badge.svg?token=IVeoGgl1rj)](https://codecov.io/gh/fclairamb/ftpserverlib)
[![GoDoc](https://godoc.org/github.com/fclairamb/ftpserverlib?status.svg)](https://godoc.org/github.com/fclairamb/ftpserverlib)
[![Mentioned in Awesome Go](https://awesome.re/mentioned-badge.svg)](https://github.com/avelino/awesome-go)

This library allows to easily build a simple and fully-featured FTP server using [afero](https://github.com/spf13/afero) as the backend filesystem.

If you're interested in a fully featured FTP server, you should use [sftpgo](https://github.com/drakkan/sftpgo) (fully featured SFTP/FTP server) or [ftpserver](https://github.com/fclairamb/ftpserver) (basic FTP server).

## Current status of the project

### Features

 * Uploading and downloading files
 * Directory listing (LIST + MLST)
 * File and directory deletion and renaming
 * TLS support (AUTH + PROT)
 * File download/upload resume support (REST)
 * Passive socket connections (PASV and EPSV commands)
 * Active socket connections (PORT and EPRT commands)
 * IPv6 support (EPSV + EPRT)
 * Small memory footprint
 * Clean code: No sleep, no panic, no global sync (only around control/transfer connection per client)
 * Uses only the standard library except for:
   * [afero](https://github.com/spf13/afero) for generic file systems handling
 * Uses standard library [log/slog](https://pkg.go.dev/log/slog) for structured logging
 * See [Supported RFCs and extensions](#supported-rfcs-and-extensions) for the complete list of commands

### Supported RFCs and extensions

Commands of an RFC that aren't listed below reply `502 Command not implemented`. Some commands are only available
when enabled by a [setting](#the-base-api) or a [driver extension](#extensions).

| Specification | Commands |
|---------------|----------|
| [RFC 959](https://datatracker.ietf.org/doc/html/rfc959) - File Transfer Protocol | `USER`, `PASS`, `CWD`, `CDUP`, `QUIT`, `PORT`, `PASV`, `TYPE` (`A`, `I`, `L 8`), `MODE` (`S`), `RETR`, `STOR`, `APPE`, `ALLO` (with `ClientDriverExtensionAllocate`), `REST`, `RNFR`, `RNTO`, `ABOR`, `DELE`, `RMD`, `MKD`, `PWD`, `LIST`, `NLST`, `SITE`, `SYST`, `STAT`, `NOOP` |
| [RFC 775](https://datatracker.ietf.org/doc/html/rfc775) - Directory oriented FTP commands | `XCWD`, `XPWD`, `XMKD`, `XRMD` |
| [RFC 2228](https://datatracker.ietf.org/doc/html/rfc2228) - FTP Security Extensions | `AUTH`, `PBSZ`, `PROT` |
| [RFC 4217](https://datatracker.ietf.org/doc/html/rfc4217) - Securing FTP with TLS | `AUTH TLS`, `PBSZ 0`, `PROT C` / `PROT P`. Data connections can be required to reuse the control connection's TLS session ([section 10.2](https://datatracker.ietf.org/doc/html/rfc4217#section-10.2), with `TLSSessionReuse`). Implicit TLS is also supported (`TLSRequired: ImplicitEncryption`) |
| [RFC 2389](https://datatracker.ietf.org/doc/html/rfc2389) - Feature negotiation | `FEAT`, `OPTS` |
| [RFC 2428](https://datatracker.ietf.org/doc/html/rfc2428) - Extensions for IPv6 and NATs | `EPRT`, `EPSV` |
| [RFC 2640](https://datatracker.ietf.org/doc/html/rfc2640) - Internationalization of FTP | `UTF8` feature, `OPTS UTF8` (paths are always UTF-8) |
| [RFC 3659](https://datatracker.ietf.org/doc/html/rfc3659) - Extensions to FTP | `SIZE`, `MDTM`, `REST STREAM`, `MLST`, `MLSD` |
| [draft-somers-ftp-mfxx](https://datatracker.ietf.org/doc/html/draft-somers-ftp-mfxx-04) - File modification time | `MFMT` |
| [draft-bryan-ftpext-hash](https://datatracker.ietf.org/doc/html/draft-bryan-ftpext-hash-02) - File hashes | `HASH`, `OPTS HASH` (with `EnableHASH`; CRC32, MD5, SHA-1, SHA-256 and SHA-512) |
| [draft-peterson-streamlined-ftp-command-extensions](https://datatracker.ietf.org/doc/html/draft-peterson-streamlined-ftp-command-extensions-10#section-4) - Available space | `AVBL` (with `ClientDriverExtensionAvailableSpace`) |
| [draft-preston-ftpext-deflate](https://datatracker.ietf.org/doc/html/draft-preston-ftpext-deflate-04) - Deflate transmission mode | `MODE Z` (with `DeflateCompressionLevel`) |

Non-standard commands:

| Command | Description |
|---------|-------------|
| `CLNT` | Client name and version (see `ClientContext.GetClientVersion`) |
| `XCRC`, `MD5`, `XMD5`, `XSHA`, `XSHA1`, `XSHA256`, `XSHA512` | File hash with a fixed algorithm, optionally on a byte range (with `EnableHASH`) |
| [`COMB`](https://help.globalscape.com/help/archive/eft6-4/mergedprojects/eft/allowingmultiparttransferscomb_command.htm) | Combine several files into one (with `EnableCOMB`) |
| `MDTM YYYYMMDDHHMMSS path` | Legacy form of `MDTM` to set the modification time (with `EnableMDTMWrite`) |
| `SITE CHMOD`, `SITE CHOWN`, `SITE MKDIR`, `SITE RMDIR` | File mode and ownership changes, directory creation and recursive removal |
| `SITE SYMLINK` | Symbolic link creation (with `ClientDriverExtensionSymlink`) |

Other `SITE` subcommands can be handled by implementing `ClientDriverExtensionSite`.

## Quick test
The easiest way to test this library is to use [ftpserver](https://github.com/fclairamb/ftpserver).

## The driver
The simplest way to get a good understanding of how the driver shall be implemented is to look at the [tests driver](https://github.com/fclairamb/ftpserverlib/blob/master/driver_test.go).

### The base API

The API is directly based on [afero](https://github.com/spf13/afero).

```go
// MainDriver handles the authentication and ClientHandlingDriver selection
type MainDriver interface {
	// GetSettings returns some general settings around the server setup
	GetSettings() (*Settings, error)

	// ClientConnected is called to send the very first welcome message
	ClientConnected(cc ClientContext) (string, error)

	// ClientDisconnected is called when the user disconnects, even if he never authenticated
	ClientDisconnected(cc ClientContext)

	// AuthUser authenticates the user and selects an handling driver
	AuthUser(cc ClientContext, user, pass string) (ClientDriver, error)

	// GetTLSConfig returns a TLS Certificate to use
	// The certificate could frequently change if we use something like "let's encrypt"
	// A nil config, like an error, means TLS is not available.
	GetTLSConfig() (*tls.Config, error)
}


// ClientDriver is the base FS implementation that allows to manipulate files
type ClientDriver interface {
	afero.Fs
}

// ClientContext is implemented on the server side to provide some access to few data around the client
type ClientContext interface {
	// Path provides the path of the current connection
	Path() string

	// SetDebug activates the debugging of this connection commands
	SetDebug(debug bool)

	// Debug returns the current debugging status of this connection commands
	Debug() bool

	// Client's ID on the server
	ID() uint32

	// Client's address
	RemoteAddr() net.Addr

	// Servers's address
	LocalAddr() net.Addr

	// Client's version can be empty
	GetClientVersion() string

	// Close closes the connection and disconnects the client.
	Close() error

	// HasTLSForControl returns true if the control connection is over TLS
	HasTLSForControl() bool

	// HasTLSForTransfers returns true if the transfer connection is over TLS
	HasTLSForTransfers() bool

	// GetLastCommand returns the last received command
	GetLastCommand() string

	// GetLastDataChannel returns the last data channel mode
	GetLastDataChannel() DataChannel
}

// Settings define all the server settings
type Settings struct {
	Listener                 net.Listener     // (Optional) To provide an already initialized listener
	ListenAddr               string           // Listening address
	PublicHost               string           // Public IP to expose (only an IP address is accepted at this stage)
	PublicIPResolver         PublicIPResolver // (Optional) To fetch a public IP lookup
	PassiveTransferPortRange PasvPortGetter   // (Optional) Port Range for data connections. Random if not specified
	PassiveTransferPortMultiplexing bool      // Allow different client IPs to share passive listener ports
	ActiveTransferPortNon20  bool             // Do not impose the port 20 for active data transfer (#88, RFC 1579)
	ActiveTransferLocalIPResolver ActiveTransferLocalIPResolver // (Optional) Local IP to dial active data connections from
	IdleTimeout              int              // Maximum inactivity time before disconnecting (#58)
	ConnectionTimeout        int              // Maximum time to establish passive or active transfer connections
	DisableMLSD              bool             // Disable MLSD support
	DisableMLST              bool             // Disable MLST support
	DisableMFMT              bool             // Disable MFMT support (modify file mtime)
	EnableMDTMWrite          bool             // Accept legacy "MDTM YYYYMMDDHHMMSS path" to set the mtime
	Banner                   string           // Banner to use in server status response
	TLSRequired              TLSRequirement   // defines the TLS mode
	DisableLISTArgs          bool             // Disable ls like options (-a,-la etc.) for directory listing
	DisableSite              bool             // Disable SITE command
	DisableActiveMode        bool             // Disable Active FTP
	EnableHASH               bool             // Enable support for calculating hash value of files
	DisableSTAT              bool             // Disable Server STATUS, STAT on files and directories will still work
	DisableSYST              bool             // Disable SYST
	EnableCOMB               bool             // Enable COMB support
	DefaultTransferType      TransferType     // Transfer type to use if the client don't send the TYPE command
	// ActiveConnectionsCheck defines the security requirements for active connections
	ActiveConnectionsCheck DataConnectionRequirement
	// PasvConnectionsCheck defines the security requirements for passive connections
	PasvConnectionsCheck DataConnectionRequirement
	// TLSSessionReuse requires TLS data connections to resume the TLS session of their control connection
	TLSSessionReuse TLSSessionReuse
}
```

### Extensions
There are a few extensions to the base afero APIs so that you can perform some operations that aren't offered by afero.

#### Pre-allocate some space
```go
// ClientDriverExtensionAllocate is an extension to support the "ALLO" - file allocation - command
type ClientDriverExtensionAllocate interface {

	// AllocateSpace reserves the space necessary to upload files
	AllocateSpace(size int) error
}
```

#### Get available space
```go
// ClientDriverExtensionAvailableSpace is an extension to implement to support
// the AVBL ftp command
type ClientDriverExtensionAvailableSpace interface {
	GetAvailableSpace(dirName string) (int64, error)
}
```

#### Create symbolic link
```go
// ClientDriverExtensionSymlink is an extension to support the "SITE SYMLINK" - symbolic link creation - command
type ClientDriverExtensionSymlink interface {

	// Symlink creates a symlink
	Symlink(oldname, newname string) error

	// SymlinkIfPossible allows to get the source of a symlink (but we don't need for now)
	// ReadlinkIfPossible(name string) (string, error)
}
```

#### Compute file hash
```go
// ClientDriverExtensionHasher is an extension to implement if you want to handle file digests
// yourself. You have to set EnableHASH to true for this extension to be called
type ClientDriverExtensionHasher interface {
	ComputeHash(name string, algo HASHAlgo, startOffset, endOffset int64) (string, error)
}
```

#### Detect transfer errors and interruptions

FTP has no length header for `STOR` uploads, so the server can't always tell
whether an upload that "ended" did so because the client sent every byte or
because it gave up. To get notified when the server *does* detect an
interruption (ABOR, dropped TCP connection, I/O error), implement the
`FileTransferError` interface on the value you return from your `afero.Fs`
`OpenFile`/`Create` (or from `ClientDriverExtentionFileTransfer.GetHandle`):

```go
type monitoredFile struct {
    afero.File
    transferErr error
}

// TransferError is called before Close whenever the transfer did not
// complete normally (ABOR, broken connection, copy error, ...).
func (f *monitoredFile) TransferError(err error) {
    f.transferErr = err
}

func (f *monitoredFile) Close() error {
    err := f.File.Close()
    if f.transferErr != nil {
        // upload was interrupted - run your "discard partial file" logic
    } else {
        // upload completed - run your "publish file" logic
    }
    return err
}
```

`TransferError` is always invoked before `Close`. Both methods are called
on the same `FileTransfer` instance, so a simple flag is enough to
distinguish the two cases. A client that closes the data connection
mid-upload without sending `ABOR` is indistinguishable from a clean
completion - this is a limitation of the FTP protocol itself, not of this
library.

## History of the project

I wanted to make a system which would accept files through FTP and redirect them to something else. Go seemed like the obvious choice and it seemed there was a lot of libraries available but it turns out none of them were in a useable state.

* [micahhausler/go-ftp](https://github.com/micahhausler/go-ftp) is a  minimalistic implementation
* [shenfeng/ftpd.go](https://github.com/shenfeng/ftpd.go) is very basic and 4 years old.
* [yob/graval](https://github.com/yob/graval) is 3 years old and “experimental”.
* [goftp/server](https://github.com/goftp/server) seemed OK but I couldn't use it on both Filezilla and the MacOs ftp client.
* [andrewarrow/paradise_ftp](https://github.com/andrewarrow/paradise_ftp) - Was the only one of the list I could test right away. This is the project I forked from.
