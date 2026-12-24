package ftpserver

import (
	"bufio"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secsy/goftp"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
)

func panicOnError(err error) {
	if err != nil {
		panic(err)
	}
}

func TestLoginSuccess(t *testing.T) {
	server := NewTestServer(t, false)
	// send a NOOP before the login, this doesn't seems possible using secsy/goftp so use the old way ...
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", server.Addr())
	require.NoError(t, err)

	defer func() {
		err = conn.Close()
		require.NoError(t, err)
	}()

	buf := make([]byte, 1024)
	readBytes, err := conn.Read(buf)
	require.NoError(t, err)

	response := string(buf[:readBytes])
	require.Equal(t, "220 TEST Server\r\n", response)

	_, err = conn.Write([]byte("NOOP\r\n"))
	require.NoError(t, err)

	readBytes, err = conn.Read(buf)
	require.NoError(t, err)

	response = string(buf[:readBytes])
	require.Equal(t, "200 OK\r\n", response)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	c, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(c.Close()) }()

	raw, err := c.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	returnCode, _, err := raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode, "Couldn't NOOP")

	returnCode, response, err = raw.SendCommand("SYST")
	require.NoError(t, err)
	require.Equal(t, StatusSystemType, returnCode)
	require.Equal(t, "UNIX Type: L8", response)

	server.settings.DisableSYST = true
	returnCode, response, err = raw.SendCommand("SYST")
	require.NoError(t, err)
	require.Equal(t, StatusCommandNotImplemented, returnCode, response)
}

func TestLoginFailure(t *testing.T) {
	server := NewTestServer(t, false)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass + "_wrong",
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	require.Error(t, err, "We should have failed to login")
}

func TestLoginCustom(t *testing.T) {
	req := require.New(t)
	driver := &MesssageDriver{}
	driver.Init()
	server := NewTestServerWithDriver(t, driver)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass + "_wrong",
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	req.NoError(err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	req.Error(err, "We should have failed to login")
}

func TestLoginNil(t *testing.T) {
	server := NewTestServer(t, true)
	req := require.New(t)

	conf := goftp.Config{
		User:     nilUser,
		Password: nilUser,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	req.Error(err)
}

func TestAuthTLS(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: false,
		TLS:   true,
	})

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
		TLSConfig: &tls.Config{
			//nolint:gosec
			InsecureSkipVerify: true,
		},
		TLSMode: goftp.TLSExplicit,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't upgrade connection to TLS")

	err = raw.Close()
	require.NoError(t, err)
}

func TestAuthExplicitTLSFailure(t *testing.T) {
	server := NewTestServer(t, false)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
		TLSConfig: &tls.Config{
			//nolint:gosec
			InsecureSkipVerify: true,
		},
		TLSMode: goftp.TLSExplicit,
	}

	c, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(c.Close()) }()

	_, err = c.OpenRawConn()
	require.Error(t, err, "Upgrade to TLS should fail, TLS is not configured server side")
}

func TestAuthTLSRequired(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: false,
		TLS:   true,
	})
	server.settings.TLSRequired = MandatoryEncryption

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	require.Error(t, err, "Plain text login must fail, TLS is required")
	require.EqualError(t, err, "unexpected response: 421-TLS is required")

	conf.TLSConfig = &tls.Config{
		//nolint:gosec
		InsecureSkipVerify: true,
	}
	conf.TLSMode = goftp.TLSExplicit

	client, err = goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	rc, _, err := raw.SendCommand(cmdSTAT)
	require.NoError(t, err)
	require.Equal(t, StatusSystemStatus, rc)
}

func TestAuthTLSVerificationFailed(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug:                true,
		TLS:                  true,
		TLSVerificationReply: tlsVerificationFailed,
	})

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
		TLSConfig: &tls.Config{
			//nolint:gosec
			InsecureSkipVerify: true,
		},
		TLSMode: goftp.TLSExplicit,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	require.Error(t, err, "TLS verification shoul fail")
}

func TestAuthTLSCertificate(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug:                true,
		TLS:                  true,
		TLSVerificationReply: tlsVerificationAuthenticated,
	})

	conf := goftp.Config{
		User: authUser,
		TLSConfig: &tls.Config{
			//nolint:gosec
			InsecureSkipVerify: true,
		},
		TLSMode: goftp.TLSExplicit,
	}

	c, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(c.Close()) }()

	raw, err := c.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	rc, _, err := raw.SendCommand(cmdSTAT)
	require.NoError(t, err)
	require.Equal(t, StatusSystemStatus, rc)
}

func TestAuthPerClientTLSRequired(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug:          true,
		TLS:            true,
		TLSRequirement: MandatoryEncryption,
	})

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	_, err = client.OpenRawConn()
	require.Error(t, err, "Plain text login must fail, TLS is required")
	require.EqualError(t, err, "unexpected response: 421-TLS is required")

	conf.TLSConfig = &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec
	}
	conf.TLSMode = goftp.TLSExplicit

	client, err = goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	rc, _, err := raw.SendCommand(cmdSTAT)
	require.NoError(t, err)
	require.Equal(t, StatusSystemStatus, rc)
}

func TestUserVerifierError(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: false,
		TLS:   true,
		// setting an invalid TLS requirement will cause the test driver
		// to return an error in PreAuthUser
		TLSRequirement: -1,
	})

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
		},
		TLSMode: goftp.TLSExplicit,
	}

	c, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(c.Close()) }()

	_, err = c.OpenRawConn()
	require.Error(t, err, "Plain text login must fail, TLS is required")
	require.EqualError(t, err, "unexpected response: 530-User rejected: invalid TLS requirement")
}

func dialRawControl(t *testing.T, addr string) *textproto.Conn {
	t.Helper()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	ctrl := textproto.NewConn(conn)

	t.Cleanup(func() { _ = ctrl.Close() })

	_, _, err = ctrl.ReadResponse(StatusServiceReady)
	require.NoError(t, err)

	return ctrl
}

func sendRawCommand(ctrl *textproto.Conn, cmd string) (int, error) {
	if _, err := ctrl.Cmd("%s", cmd); err != nil {
		return 0, err
	}

	code, _, err := ctrl.ReadResponse(0)

	return code, err
}

// tokenAuthProvider makes the driver accept any user name, empty included,
// with the password "token", and reports whether AuthUser was called.
func tokenAuthProvider(driver *TestServerDriver) *atomic.Bool {
	called := &atomic.Bool{}
	driver.AuthProvider = func(_, pass string) (ClientDriver, error) {
		called.Store(true)

		if pass == "token" {
			return NewTestClientDriver(driver), nil
		}

		return nil, errBadUserNameOrPassword
	}

	return called
}

func TestPassWithoutUserTLSRequired(t *testing.T) {
	t.Parallel()

	driver := &TestServerDriver{Debug: false, TLS: true}
	authCalled := tokenAuthProvider(driver)
	server := NewTestServerWithTestDriver(t, driver)
	server.settings.TLSRequired = MandatoryEncryption

	ctrl := dialRawControl(t, server.Addr())

	code, err := sendRawCommand(ctrl, "PASS token")
	require.NoError(t, err)
	require.NotEqual(t, StatusUserLoggedIn, code)
	require.Equal(t, StatusServiceNotAvailable, code)
	require.False(t, authCalled.Load())

	code, err = sendRawCommand(ctrl, "PWD")
	if err == nil {
		require.NotEqual(t, StatusPathCreated, code)
	}
}

func TestPassWithoutUser(t *testing.T) {
	t.Parallel()

	driver := &TestServerDriver{Debug: false}
	authCalled := tokenAuthProvider(driver)
	server := NewTestServerWithTestDriver(t, driver)

	ctrl := dialRawControl(t, server.Addr())

	code, err := sendRawCommand(ctrl, "PASS token")
	require.NoError(t, err)
	require.Equal(t, StatusBadCommandSequence, code)
	require.False(t, authCalled.Load())

	code, err = sendRawCommand(ctrl, "PWD")
	require.NoError(t, err)
	require.Equal(t, StatusNotLoggedIn, code)

	// A regular USER/PASS sequence still logs in
	code, err = sendRawCommand(ctrl, "USER "+authUser)
	require.NoError(t, err)
	require.Equal(t, StatusUserOK, code)

	code, err = sendRawCommand(ctrl, "PASS token")
	require.NoError(t, err)
	require.Equal(t, StatusUserLoggedIn, code)
	require.True(t, authCalled.Load())

	code, err = sendRawCommand(ctrl, "PWD")
	require.NoError(t, err)
	require.Equal(t, StatusPathCreated, code)
}

func TestUserEndsPreviousLogin(t *testing.T) {
	t.Parallel()

	server := NewTestServer(t, false)
	ctrl := dialRawControl(t, server.Addr())

	code, err := sendRawCommand(ctrl, "USER "+authUser)
	require.NoError(t, err)
	require.Equal(t, StatusUserOK, code)

	code, err = sendRawCommand(ctrl, "PASS "+authPass)
	require.NoError(t, err)
	require.Equal(t, StatusUserLoggedIn, code)

	code, err = sendRawCommand(ctrl, "MKD dir")
	require.NoError(t, err)
	require.Equal(t, StatusPathCreated, code)

	// After a new USER, nothing may run with the previous user's driver until PASS
	code, err = sendRawCommand(ctrl, "USER someone-else")
	require.NoError(t, err)
	require.Equal(t, StatusUserOK, code)

	code, err = sendRawCommand(ctrl, "RMD dir")
	require.NoError(t, err)
	require.Equal(t, StatusNotLoggedIn, code)

	// Logging in again gives the directory back untouched
	code, err = sendRawCommand(ctrl, "USER "+authUser)
	require.NoError(t, err)
	require.Equal(t, StatusUserOK, code)

	code, err = sendRawCommand(ctrl, "PASS "+authPass)
	require.NoError(t, err)
	require.Equal(t, StatusUserLoggedIn, code)

	code, err = sendRawCommand(ctrl, "RMD dir")
	require.NoError(t, err)
	require.Equal(t, StatusFileOK, code)
}

func TestUserResetsSessionState(t *testing.T) {
	t.Parallel()

	//nolint:sloglint // DiscardHandler requires Go 1.23+
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serverConn, clientConn := net.Pipe()

	t.Cleanup(func() { _ = clientConn.Close() })

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	// State left by a previous login
	handler := &clientHandler{
		conn:         serverConn,
		writer:       bufio.NewWriter(serverConn),
		server:       &FtpServer{driver: &TestServerDriver{}, settings: &Settings{}, Logger: logger},
		logger:       logger,
		driver:       afero.NewMemMapFs(),
		user:         authUser,
		userAccepted: true,
		path:         "/dir",
		ctxRest:      3,
		ctxRnfr:      "/dir/file",
	}

	require.NoError(t, handler.handleUSER("someone-else"))
	require.Nil(t, handler.driver)
	require.Equal(t, "someone-else", handler.user)
	require.Equal(t, "/", handler.Path())
	require.Zero(t, handler.ctxRest)
	require.Empty(t, handler.ctxRnfr)
}

// startDirDriver sets a start directory for the user in PreAuthUser
type startDirDriver struct {
	*TestServerDriver
}

func (d *startDirDriver) PreAuthUser(cc ClientContext, user string) error {
	cc.SetPath("/start")

	return d.TestServerDriver.PreAuthUser(cc, user)
}

func TestUserKeepsStartDirectoryFromDriver(t *testing.T) {
	t.Parallel()

	//nolint:sloglint // DiscardHandler requires Go 1.23+
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	serverConn, clientConn := net.Pipe()

	t.Cleanup(func() { _ = clientConn.Close() })

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	driver := &startDirDriver{TestServerDriver: &TestServerDriver{}}
	handler := &clientHandler{
		conn:   serverConn,
		writer: bufio.NewWriter(serverConn),
		server: &FtpServer{driver: driver, settings: &Settings{}, Logger: logger},
		logger: logger,
		driver: afero.NewMemMapFs(),
		path:   "/previous",
	}

	// The session is reset before the driver's hooks run, so the start directory they set is kept
	require.NoError(t, handler.handleUSER(authUser))
	require.Equal(t, "/start", handler.Path())
}

// connectedDirDriver sets a start directory in ClientConnected
type connectedDirDriver struct {
	*TestServerDriver
}

func (d *connectedDirDriver) ClientConnected(cc ClientContext) (string, error) {
	cc.SetPath("/start")

	return d.TestServerDriver.ClientConnected(cc)
}

func TestUserKeepsStartDirectoryFromClientConnected(t *testing.T) {
	t.Parallel()

	driver := &connectedDirDriver{TestServerDriver: &TestServerDriver{}}
	driver.Init()

	server := NewTestServerWithDriver(t, driver)
	require.NotNil(t, server)

	ctrl := dialRawControl(t, server.Addr())

	login := func() {
		code, err := sendRawCommand(ctrl, "USER "+authUser)
		require.NoError(t, err)
		require.Equal(t, StatusUserOK, code)

		code, err = sendRawCommand(ctrl, "PASS "+authPass)
		require.NoError(t, err)
		require.Equal(t, StatusUserLoggedIn, code)
	}

	requirePath := func(expected string) {
		_, err := ctrl.Cmd("PWD")
		require.NoError(t, err)

		_, message, err := ctrl.ReadResponse(StatusPathCreated)
		require.NoError(t, err)
		require.Contains(t, message, `"`+expected+`"`)
	}

	// The first USER doesn't replace a login: the directory set by the driver is kept
	login()
	requirePath("/start")

	// A USER that replaces a login resets it
	login()
	requirePath("/")
}

// pipelinedLoginServer starts a server whose AuthProvider accepts authPass, and
// on any other password returns an error along with a file system when
// driverOnError is set. It returns the file system and a counter of AuthUser calls.
func pipelinedLoginServer(
	t *testing.T, idleTimeout int, driverOnError bool,
) (*FtpServer, *TestServerDriver, afero.Fs, *atomic.Int32) {
	t.Helper()

	memFs := afero.NewMemMapFs()
	calls := &atomic.Int32{}
	driver := &TestServerDriver{
		Debug:    false,
		Settings: &Settings{IdleTimeout: idleTimeout},
	}
	driver.AuthProvider = func(_, pass string) (ClientDriver, error) {
		calls.Add(1)

		if pass == authPass {
			return memFs, nil
		}

		if driverOnError {
			return memFs, errBadUserNameOrPassword
		}

		return nil, errBadUserNameOrPassword
	}

	server := NewTestServerWithTestDriver(t, driver)

	return server, driver, memFs, calls
}

// sendPipelined sends all the lines in one write and returns the control connection.
func sendPipelined(t *testing.T, addr string, lines ...string) *textproto.Conn {
	t.Helper()

	ctrl := dialRawControl(t, addr)
	payload := strings.Join(lines, "\r\n") + "\r\n"
	_, err := ctrl.W.WriteString(payload)
	require.NoError(t, err)
	require.NoError(t, ctrl.W.Flush())

	return ctrl
}

// waitClientsGone waits until the server handled the end of every client.
func waitClientsGone(t *testing.T, driver *TestServerDriver) {
	t.Helper()

	require.Eventually(t, func() bool {
		driver.clientMU.Lock()
		defer driver.clientMU.Unlock()

		return len(driver.Clients) == 0
	}, 5*time.Second, 10*time.Millisecond)
}

// expectRefusedThenEOF reads the 331 and 530 replies, then the end of the connection.
func expectRefusedThenEOF(t *testing.T, ctrl *textproto.Conn) {
	t.Helper()

	_, _, err := ctrl.ReadResponse(StatusUserOK)
	require.NoError(t, err)

	_, _, err = ctrl.ReadResponse(StatusNotLoggedIn)
	require.NoError(t, err)

	_, err = ctrl.ReadLine()
	require.ErrorIs(t, err, io.EOF)
}

func TestPipelinedCommandsAfterRefusedLogin(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name        string
		idleTimeout int
	}{
		{"idle-timeout-disabled", -1},
		{"idle-timeout-default", 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			server, driver, memFs, calls := pipelinedLoginServer(t, testCase.idleTimeout, true)

			ctrl := sendPipelined(t, server.Addr(), "USER "+authUser, "PASS wrong", "MKD newdir")
			expectRefusedThenEOF(t, ctrl)
			waitClientsGone(t, driver)

			_, err := memFs.Stat("/newdir")
			require.ErrorIs(t, err, os.ErrNotExist, "MKD must not run after a refused login")
			require.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestPipelinedLoginAttemptsAfterRefusedLogin(t *testing.T) {
	t.Parallel()

	server, driver, memFs, calls := pipelinedLoginServer(t, -1, false)

	ctrl := sendPipelined(t, server.Addr(),
		"USER "+authUser, "PASS wrong", "USER "+authUser, "PASS "+authPass, "MKD newdir")
	expectRefusedThenEOF(t, ctrl)
	waitClientsGone(t, driver)

	require.Equal(t, int32(1), calls.Load(), "the second AuthUser must not be called")

	_, err := memFs.Stat("/newdir")
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestPipelinedCommandsAfterGoodLogin(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name        string
		idleTimeout int
	}{
		{"idle-timeout-disabled", -1},
		{"idle-timeout-default", 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			server, _, memFs, _ := pipelinedLoginServer(t, testCase.idleTimeout, true)

			ctrl := sendPipelined(t, server.Addr(), "USER "+authUser, "PASS "+authPass, "MKD newdir")

			_, _, err := ctrl.ReadResponse(StatusUserOK)
			require.NoError(t, err)

			_, _, err = ctrl.ReadResponse(StatusUserLoggedIn)
			require.NoError(t, err)

			_, _, err = ctrl.ReadResponse(StatusPathCreated)
			require.NoError(t, err)

			info, err := memFs.Stat("/newdir")
			require.NoError(t, err)
			require.True(t, info.IsDir())
		})
	}
}

func TestHandlePASSDropsDriverOnError(t *testing.T) {
	t.Parallel()

	//nolint:sloglint // DiscardHandler requires Go 1.23+
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	driver := &TestServerDriver{}
	driver.AuthProvider = func(_, _ string) (ClientDriver, error) {
		return afero.NewMemMapFs(), errBadUserNameOrPassword
	}

	serverConn, clientConn := net.Pipe()

	t.Cleanup(func() { _ = clientConn.Close() })

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	handler := &clientHandler{
		conn:   serverConn,
		writer: bufio.NewWriter(serverConn),
		server: &FtpServer{driver: driver, settings: &Settings{}, Logger: logger},
		logger: logger,
		// A previous login's driver must not survive a failed re-login either
		driver:       afero.NewMemMapFs(),
		user:         authUser,
		userAccepted: true,
	}

	require.NoError(t, handler.handlePASS("wrong"))
	require.Nil(t, handler.driver)
	require.True(t, handler.isClosed())
}

// nilTLSConfigDriver is a driver whose GetTLSConfig returns a nil config without an error
type nilTLSConfigDriver struct {
	*TestServerDriver
}

func (d *nilTLSConfigDriver) GetTLSConfig() (*tls.Config, error) {
	return nil, nil //nolint:nilnil // a nil config means TLS is not available
}

func newNilTLSConfigServer(t *testing.T) *FtpServer {
	t.Helper()

	driver := &nilTLSConfigDriver{TestServerDriver: &TestServerDriver{Settings: &Settings{}}}
	driver.Init()

	return NewTestServerWithDriver(t, driver)
}

func TestAuthTLSNilConfig(t *testing.T) {
	req := require.New(t)

	for _, nilConfig := range []bool{true, false} {
		var server *FtpServer
		if nilConfig {
			server = newNilTLSConfigServer(t)
		} else {
			server = NewTestServerWithTestDriver(t, &TestServerDriver{TLS: true})
		}

		dialer := &net.Dialer{Timeout: 5 * time.Second}
		conn, err := dialer.DialContext(t.Context(), "tcp", server.Addr())
		req.NoError(err)

		reader := textproto.NewConn(conn)

		_, _, err = reader.ReadResponse(StatusServiceReady)
		req.NoError(err)

		req.NoError(reader.PrintfLine("AUTH TLS"))

		if !nilConfig {
			// Positive control: a real config starts the TLS negotiation
			_, _, err = reader.ReadResponse(StatusAuthAccepted)
			req.NoError(err)

			tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test certificate
			req.NoError(tlsConn.HandshakeContext(t.Context()))
			req.NoError(tlsConn.Close())

			continue
		}

		code, message, err := reader.ReadResponse(StatusActionNotTaken)
		req.NoError(err, "AUTH must be refused when the driver has no TLS config, got %d %s", code, message)
		req.Equal("Cannot get a TLS config: TLS is not available", message)

		// The control connection stays usable in clear text
		req.NoError(reader.PrintfLine("NOOP"))

		_, _, err = reader.ReadResponse(StatusOK)
		req.NoError(err)

		req.NoError(reader.Close())
	}
}

func TestTransferTLSNilConfig(t *testing.T) {
	req := require.New(t)
	server := newNilTLSConfigServer(t)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	req.NoError(err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err, "Couldn't open raw connection")

	defer func() { req.NoError(raw.Close()) }()

	// Positive control: without PROT P, passive mode does not need a TLS config
	returnCode, _, err := raw.SendCommand("PASV")
	req.NoError(err)
	req.Equal(StatusEnteringPASV, returnCode)

	returnCode, _, err = raw.SendCommand("PROT P")
	req.NoError(err)
	req.Equal(StatusOK, returnCode)

	returnCode, response, err := raw.SendCommand("PASV")
	req.NoError(err)
	req.Equal(StatusServiceNotAvailable, returnCode)
	req.Equal("Cannot get a TLS config: TLS is not available", response)

	returnCode, response, err = raw.SendCommand("PORT 127,0,0,1,4,1")
	req.NoError(err)
	req.Equal(StatusServiceNotAvailable, returnCode)
	req.Equal("Cannot get a TLS config for active connection: TLS is not available", response)
}
