package ftpserver

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/secsy/goftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tlsSessionReuseServerName = "127.0.0.1"

func newTLSSessionReuseServer(t *testing.T, settings *Settings) *FtpServer {
	t.Helper()

	if settings == nil {
		settings = &Settings{}
	}

	settings.TLSSessionReuse = TLSSessionReuseRequired
	settings.ActiveTransferPortNon20 = true
	// a refused data connection makes the server wait until the timeout
	settings.ConnectionTimeout = 1

	return NewTestServerWithTestDriver(t, &TestServerDriver{Debug: true, TLS: true, Settings: settings})
}

// newTLSSessionReuseClientConfig returns the TLS config of a client: a client resumes sessions only with a session
// cache, and finds the control connection's session for the data connections by the server name
func newTLSSessionReuseClientConfig(maxVersion uint16, resume bool) *tls.Config {
	config := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test certificate
		ServerName:         tlsSessionReuseServerName,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         maxVersion,
	}

	if resume {
		config.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	}

	return config
}

func dialTLSSessionReuseClient(t *testing.T, server *FtpServer, tlsConfig *tls.Config, active bool) *goftp.Client {
	t.Helper()

	client, err := goftp.DialConfig(goftp.Config{
		User:            authUser,
		Password:        authPass,
		TLSConfig:       tlsConfig,
		TLSMode:         goftp.TLSExplicit,
		ActiveTransfers: active,
	}, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	t.Cleanup(func() { panicOnError(client.Close()) })

	return client
}

func TestTLSSessionReuseRequired(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		maxVersion uint16
		active     bool
	}{
		{"TLS 1.2 passive", tls.VersionTLS12, false},
		{"TLS 1.3 passive", tls.VersionTLS13, false},
		{"TLS 1.2 active", tls.VersionTLS12, true},
		{"TLS 1.3 active", tls.VersionTLS13, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server := newTLSSessionReuseServer(t, nil)
			client := dialTLSSessionReuseClient(t, server,
				newTLSSessionReuseClientConfig(testCase.maxVersion, true), testCase.active)

			file := createTemporaryFile(t, 10*1024)
			hashUpload := hashFile(t, file)
			ftpUpload(t, client, file, "file.bin")
			hashDownload := ftpDownloadAndHash(t, client, "file.bin")
			require.Equal(t, hashUpload, hashDownload, "The two files don't have the same hash")

			_, err := client.ReadDir("/")
			require.NoError(t, err)
		})
	}
}

func TestTLSSessionReuseRequiredWithoutResumption(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		active bool
	}{
		{"passive mode", false},
		{"active mode", true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server := newTLSSessionReuseServer(t, nil)
			client := dialTLSSessionReuseClient(t, server,
				newTLSSessionReuseClientConfig(tls.VersionTLS13, false), testCase.active)

			_, err := client.ReadDir("/")
			require.Error(t, err, "a data connection with a new TLS session must be refused")
			require.Contains(t, err.Error(), "522")
		})
	}
}

// TestTLSSessionReusePassivePortRace checks that a peer that connects first to a client's passive port gets no data,
// even with a session of its own on the same server, gets no session ticket it could resume later, and doesn't make
// the client's transfer fail
func TestTLSSessionReusePassivePortRace(t *testing.T) {
	for _, maxVersion := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(maxVersion), func(t *testing.T) {
			req := require.New(t)
			server := newTLSSessionReuseServer(t, &Settings{PasvConnectionsCheck: IPMatchDisabled})

			// the attacker is a client of the same server, so it holds a session ticket of this server
			attackerConfig := newTLSSessionReuseClientConfig(maxVersion, true)
			attacker := dialTLSSessionReuseClient(t, server, attackerConfig, false)
			_, err := attacker.ReadDir("/")
			req.NoError(err)

			victimConfig := newTLSSessionReuseClientConfig(maxVersion, true)
			victim := dialTLSSessionReuseClient(t, server, victimConfig, false)
			ftpUpload(t, victim, createTemporaryFile(t, 1024), "file.bin")

			raw, err := victim.OpenRawConn()
			req.NoError(err)

			defer func() { panicOnError(raw.Close()) }()

			// alone on the passive port, the attacker is refused, and the transfer fails at the timeout
			attackerConn := tls.Client(dialTCP(t, sendPASV(t, raw)), attackerConfig)
			attackerData := readAllAsync(attackerConn)

			req.NoError(raw.SendCommandNoWaitResponse("LIST /"))
			requireResponse(t, raw, StatusFileStatusOK)
			requireResponse(t, raw, StatusTLSNegotiationFailed)
			req.Empty(<-attackerData)
			req.False(attackerConn.ConnectionState().DidResume)

			// connecting first again, with whatever ticket it got, the attacker is refused, and the victim is served
			address := sendPASV(t, raw)
			attackerConn = tls.Client(dialTCP(t, address), attackerConfig)
			victimConn := tls.Client(dialTCP(t, address), victimConfig)
			attackerData = readAllAsync(attackerConn)
			victimData := readAllAsync(victimConn)

			req.NoError(raw.SendCommandNoWaitResponse("LIST /"))
			requireResponse(t, raw, StatusFileStatusOK)
			requireResponse(t, raw, StatusClosingDataConn)
			req.Contains(string(<-victimData), "file.bin")
			req.True(victimConn.ConnectionState().DidResume)
			req.Empty(<-attackerData, "the attacker must get no data")
			req.False(attackerConn.ConnectionState().DidResume)
		})
	}
}

// readAllAsync reads a connection until it is closed and closes it
func readAllAsync(conn net.Conn) <-chan []byte {
	result := make(chan []byte, 1)

	go func() {
		data, _ := io.ReadAll(conn)
		_ = conn.Close()
		result <- data
	}()

	return result
}

// TestTLSSessionReuseClientClosed checks that no reply follows the 150 when the client is closed during the TLS
// handshake of its data connection
func TestTLSSessionReuseClientClosed(t *testing.T) {
	req := require.New(t)
	driver := &TestServerDriver{Debug: true, TLS: true, Settings: &Settings{
		TLSSessionReuse:   TLSSessionReuseRequired,
		ConnectionTimeout: 10,
	}}
	server := NewTestServerWithTestDriver(t, driver)
	client := dialTLSSessionReuseClient(t, server, newTLSSessionReuseClientConfig(tls.VersionTLS13, true), false)

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { _ = raw.Close() }()

	// a data connection that never starts its TLS handshake
	dataConn := dialTCP(t, sendPASV(t, raw))

	defer func() { panicOnError(dataConn.Close()) }()

	req.NoError(raw.SendCommandNoWaitResponse("LIST /"))
	requireResponse(t, raw, StatusFileStatusOK)

	driver.clientMU.Lock()
	clients := append([]ClientContext(nil), driver.Clients...)
	driver.clientMU.Unlock()

	for _, clientContext := range clients {
		req.NoError(clientContext.Close())
	}

	returnCode, response, err := raw.ReadResponse()
	req.Error(err, "unexpected reply %d %s", returnCode, response)
}

// TestTLSSessionReuseWithoutControlTLS checks that a client that asks for protected data connections without TLS on
// the control connection gets none, as RFC 4217, section 9, requires
func TestTLSSessionReuseWithoutControlTLS(t *testing.T) {
	req := require.New(t)
	server := newTLSSessionReuseServer(t, nil)

	client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
	req.NoError(err)

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { panicOnError(raw.Close()) }()

	returnCode, response, err := raw.SendCommand("PROT P")
	req.NoError(err)
	req.Equal(StatusOK, returnCode, response)

	returnCode, response, err = raw.SendCommand("PASV")
	req.NoError(err)
	req.Equal(StatusServiceNotAvailable, returnCode, response)
	req.Contains(response, errTLSSessionReuseNoControlTLS.Error())
}

// TestTLSSessionReuseUnsupportedConfig checks that AUTH TLS is refused when the driver's TLS config can't be used
func TestTLSSessionReuseUnsupportedConfig(t *testing.T) {
	req := require.New(t)
	driver := &TestServerDriver{
		TLS:               true,
		Settings:          &Settings{TLSSessionReuse: TLSSessionReuseRequired},
		tlsConfigModifier: func(config *tls.Config) { config.SessionTicketsDisabled = true },
	}
	server := NewTestServerWithTestDriver(t, driver)

	conn := dialTCP(t, server.Addr())

	defer func() { panicOnError(conn.Close()) }()

	reader := bufio.NewReader(conn)
	_, err := reader.ReadString('\n')
	req.NoError(err)

	_, err = conn.Write([]byte("AUTH TLS\r\n"))
	req.NoError(err)

	response, err := reader.ReadString('\n')
	req.NoError(err)
	req.True(strings.HasPrefix(response, strconv.Itoa(StatusActionNotTaken)), response)
	req.Contains(response, errTLSSessionReuseConfig.Error())
}

func dialTCP(t *testing.T, address string) net.Conn {
	t.Helper()

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(t.Context(), "tcp", address)
	require.NoError(t, err)

	return conn
}

func requireResponse(t *testing.T, raw goftp.RawConn, expectedCode int) {
	t.Helper()

	returnCode, response, err := raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, expectedCode, returnCode, response)
}

// sendPASV sends PASV on a raw connection and returns the address of the passive port
func sendPASV(t *testing.T, raw goftp.RawConn) string {
	t.Helper()

	returnCode, response, err := raw.SendCommand("PASV")
	require.NoError(t, err)
	require.Equal(t, StatusEnteringPASV, returnCode, response)

	matches := regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`).FindStringSubmatch(response)
	require.Len(t, matches, 7)

	portHigh, err := strconv.Atoi(matches[5])
	require.NoError(t, err)

	portLow, err := strconv.Atoi(matches[6])
	require.NoError(t, err)

	return net.JoinHostPort(tlsSessionReuseServerName, strconv.Itoa(portHigh*256+portLow))
}

func TestTLSSessionReuseImplicitTLS(t *testing.T) {
	driver := &TestServerDriver{
		TLS: true,
		Settings: &Settings{
			TLSRequired:     ImplicitEncryption,
			TLSSessionReuse: TLSSessionReuseRequired,
		},
	}
	driver.Init()

	server := NewFtpServer(driver)
	err := server.Listen()
	require.ErrorIs(t, err, errTLSSessionReuseConfig)
}

func TestTLSSessionReuseConfigs(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		config *tls.Config
	}{
		{"session tickets disabled", &tls.Config{SessionTicketsDisabled: true}},
		{"GetConfigForClient", &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }, //nolint:nilnil
		}},
		{"WrapSession", &tls.Config{
			WrapSession: func(tls.ConnectionState, *tls.SessionState) ([]byte, error) { return nil, nil },
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, _, err := newTLSSessionReuseConfigs(testCase.config)
			require.ErrorIs(t, err, errTLSSessionReuseConfig)
		})
	}

	verified := 0
	base := &tls.Config{
		VerifyConnection: func(tls.ConnectionState) error {
			verified++

			return nil
		},
	}

	control, transfer, err := newTLSSessionReuseConfigs(base)
	require.NoError(t, err)
	assert.NotSame(t, base, control)
	assert.NotSame(t, base, transfer)

	require.ErrorIs(t, transfer.VerifyConnection(tls.ConnectionState{}), errTLSSessionNotReused)
	assert.Equal(t, 0, verified, "the driver's check runs only for a resumed session")

	require.NoError(t, transfer.VerifyConnection(tls.ConnectionState{DidResume: true}))
	assert.Equal(t, 1, verified)
}
