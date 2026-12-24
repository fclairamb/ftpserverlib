package ftpserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secsy/goftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getABORCmd() string {
	runes := []rune{rune(242), rune(255)}
	str := string(runes)

	return str + "ABOR"
}

func createTemporaryFile(t *testing.T, targetSize int) *os.File {
	t.Helper()

	var file *os.File

	var fileErr error

	file, fileErr = os.CreateTemp("", "ftpserver")
	require.NoError(t, fileErr, "Temporary file creation error")

	//nolint: gosec
	src := rand.New(rand.NewSource(0))
	_, err := io.CopyN(file, src, int64(targetSize))
	require.NoError(t, err, "Couldn't copy")

	t.Cleanup(func() {
		err = file.Close()
		assert.NoError(t, err, "Problem closing file", file.Name())
		err := os.Remove(file.Name())
		require.NoError(t, err, "Problem deleting file", file.Name())
	})

	return file
}

func hashFile(t *testing.T, file *os.File) string {
	t.Helper()

	_, err := file.Seek(0, 0)
	require.NoError(t, err, "Couldn't seek")

	hashser := sha256.New()
	_, err = io.Copy(hashser, file)
	require.NoError(t, err, "Couldn't hashUpload")

	hash := hex.EncodeToString(hashser.Sum(nil))

	_, err = file.Seek(0, 0)
	require.NoError(t, err, "Couldn't seek")

	return hash
}

func ftpUpload(t *testing.T, ftp *goftp.Client, file io.ReadSeeker, filename string) {
	t.Helper()

	_, err := file.Seek(0, 0)
	require.NoError(t, err, "Couldn't seek")

	err = ftp.Store(filename+".tmp", file)
	require.NoError(t, err, "Couldn't upload bin")

	err = ftp.Rename(filename+".tmp", filename)
	require.NoError(t, err, "Can't rename file")

	_, err = ftp.Stat(filename)
	require.NoError(t, err, "Couldn't get the size of file1.bin")

	if stats, err := ftp.Stat(filename); err != nil {
		// That's acceptable for now
		t.Log("Couldn't stat file:", err)
	} else {
		found := false
		if strings.HasSuffix(stats.Name(), filename) || strings.HasSuffix(filename, stats.Name()) {
			found = true
		}

		if !found {
			t.Fatal("STAT: Couldn't find file !")
		}
	}
}

func ftpDownloadAndHash(t *testing.T, ftp *goftp.Client, filename string) string {
	t.Helper()

	hasher := sha256.New()
	err := ftp.Retrieve(filename, hasher)
	require.NoError(t, err, "Couldn't fetch file")

	return hex.EncodeToString(hasher.Sum(nil))
}

type ftpDownloadOptions struct {
	deflateMode bool
	otherWriter io.Writer
}

func ftpDownloadAndHashWithRawConnection(
	t *testing.T, raw goftp.RawConn, fileName string, options *ftpDownloadOptions,
) string {
	t.Helper()

	req := require.New(t)
	hasher := sha256.New()

	if options == nil {
		options = &ftpDownloadOptions{}
	}

	dcGetter, err := raw.PrepareDataConn()
	req.NoError(err)

	returnCode, response, err := raw.SendCommand("RETR %v", fileName)
	require.NoError(t, err)
	req.Equal(StatusFileStatusOK, returnCode, response)

	dataConn, err := dcGetter()
	req.NoError(err)

	var transfer io.ReadWriter = dataConn

	if options.deflateMode {
		transfer, err = newDeflateTransfer(transfer, 5)
		req.NoError(err)
	}

	var writer io.Writer = hasher

	if options.otherWriter != nil {
		writer = io.MultiWriter(writer, options.otherWriter)
	}

	_, err = io.Copy(writer, transfer)
	req.NoError(err)

	err = dataConn.Close()
	req.NoError(err)

	returnCode, response, err = raw.ReadResponse()
	req.NoError(err)
	req.Equal(StatusClosingDataConn, returnCode, response)

	return hex.EncodeToString(hasher.Sum(nil))
}

type ftpUploadOptions struct {
	appendFile  bool
	deflateMode bool
}

func ftpUploadWithRawConnection(
	t *testing.T, raw goftp.RawConn, file io.Reader, fileName string, options *ftpUploadOptions,
) {
	t.Helper()

	req := require.New(t)
	dcGetter, err := raw.PrepareDataConn()
	req.NoError(err)

	if options == nil {
		options = &ftpUploadOptions{}
	}

	cmd := "STOR"
	if options.appendFile {
		cmd = "APPE"
	}

	returnCode, response, err := raw.SendCommand("%v %v", cmd, fileName)
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode, response)

	dataConn, err := dcGetter()
	req.NoError(err)

	var transfer io.ReadWriter = dataConn

	if options.deflateMode {
		transfer, err = newDeflateTransfer(transfer, 5)
		req.NoError(err)
	}

	_, err = io.Copy(transfer, file)
	req.NoError(err)

	// Finalize deflate transfer to write end-of-stream marker (BFINAL block)
	if finalizer, ok := transfer.(TransferFinalizer); ok {
		req.NoError(finalizer.FinalizeTransfer())
	} else if transferFlusher, ok := transfer.(Flusher); ok {
		// Only flush if not a TransferFinalizer (FinalizeTransfer already flushes for deflate)
		req.NoError(transferFlusher.Flush())
	}

	err = dataConn.Close()
	req.NoError(err)

	returnCode, response, err = raw.ReadResponse()
	req.NoError(err)
	assert.Equal(t, StatusClosingDataConn, returnCode, response)
}

func ftpDelete(t *testing.T, ftp *goftp.Client, filename string) {
	t.Helper()

	err := ftp.Delete(filename)
	require.NoError(t, err, "Couldn't delete file "+filename)

	err = ftp.Delete(filename)
	require.Error(t, err, "Should have had a problem deleting "+filename)
}

func TestTransferIPv6(t *testing.T) {
	t.Parallel()

	createServer := func() *FtpServer {
		server := NewTestServerWithTestDriver(
			t,
			&TestServerDriver{
				Debug: false,
				Settings: &Settings{
					ActiveTransferPortNon20: true,
					ListenAddr:              "[::1]:0",
				},
			},
		)

		if server == nil {
			t.Skip("IPv6 is not supported here")
		}

		return server
	}

	t.Run("active", func(t *testing.T) {
		t.Parallel()

		s := createServer()
		testTransferOnConnection(t, s, true, false, false)
	})
	t.Run("passive", func(t *testing.T) {
		t.Parallel()

		s := createServer()
		testTransferOnConnection(t, s, false, false, false)
	})
}

// TestTransfer validates the upload of file in both active and passive mode
func TestTransfer(t *testing.T) {
	t.Parallel()

	t.Run("without-tls", func(t *testing.T) {
		t.Parallel()
		server := NewTestServerWithTestDriver(
			t,
			&TestServerDriver{
				Debug: false,
				Settings: &Settings{
					ActiveTransferPortNon20: true,
				},
			},
		)

		testTransferOnConnection(t, server, false, false, false)
		testTransferOnConnection(t, server, true, false, false)
	})
	t.Run("with-tls", func(t *testing.T) {
		t.Parallel()
		server := NewTestServerWithTestDriver(
			t,
			&TestServerDriver{
				Debug: false,
				TLS:   true,
				Settings: &Settings{
					ActiveTransferPortNon20: true,
				},
			},
		)

		testTransferOnConnection(t, server, false, true, false)
		testTransferOnConnection(t, server, true, true, false)
	})

	t.Run("with-implicit-tls", func(t *testing.T) {
		t.Parallel()
		server := NewTestServerWithTestDriver(t, &TestServerDriver{
			Debug: false,
			TLS:   true,
			Settings: &Settings{
				ActiveTransferPortNon20: true,
				TLSRequired:             ImplicitEncryption,
			},
		})

		testTransferOnConnection(t, server, false, true, true)
		testTransferOnConnection(t, server, true, true, true)
	})
}

func testTransferOnConnection(t *testing.T, server *FtpServer, active, enableTLS, implicitTLS bool) {
	t.Helper()

	conf := goftp.Config{
		User:            authUser,
		Password:        authPass,
		ActiveTransfers: active,
	}
	if enableTLS {
		conf.TLSConfig = &tls.Config{
			//nolint:gosec
			InsecureSkipVerify: true,
		}
		if implicitTLS {
			conf.TLSMode = goftp.TLSImplicit
		} else {
			conf.TLSMode = goftp.TLSExplicit
		}
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	var hashUpload, hashDownload string
	{ // We create a 10MB file and upload it
		file := createTemporaryFile(t, 10*1024*1024)
		hashUpload = hashFile(t, file)
		ftpUpload(t, client, file, "file.bin")
	}

	{ // We download the file we just uploaded
		hashDownload = ftpDownloadAndHash(t, client, "file.bin")
		ftpDelete(t, client, "file.bin")
	}

	// We make sure the hashes of the two files match
	require.Equal(t, hashUpload, hashDownload, "The two files don't have the same hash")
}

func TestActiveModeDisabled(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: false,
		Settings: &Settings{
			ActiveTransferPortNon20: true,
			DisableActiveMode:       true,
		},
	})

	conf := goftp.Config{
		User:            authUser,
		Password:        authPass,
		ActiveTransfers: true,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	file := createTemporaryFile(t, 10*1024)
	err = client.Store("file.bin", file)
	require.Error(t, err, "active mode is disabled, upload must fail")
	require.Contains(t, err.Error(), "421-PORT command is disabled")
}

// TestFailedTransfer validates the handling of failed transfer caused by file access issues
func TestFailedTransfer(t *testing.T) {
	server := NewTestServer(t, false)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	// We create a 1KB file and upload it
	file := createTemporaryFile(t, 1*1024)
	err = client.Store("/non/existing/path/file.bin", file)
	require.Error(t, err, "This upload should have failed")

	err = client.Store("file.bin", file)
	require.NoError(t, err, "This upload should have succeeded")
}

func TestBogusTransferStart(t *testing.T) {
	server := NewTestServer(t, false)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	returnCode, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, returnCode.Close()) }()

	{ // Completely bogus port declaration
		status, resp, err := returnCode.SendCommand("PORT something")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
	}

	{ // Completely bogus port declaration
		status, resp, err := returnCode.SendCommand("EPRT something")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
	}

	{ // Bad port number: 0
		status, resp, err := returnCode.SendCommand("EPRT |2|::1|0|")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
	}

	{ // Bad IP
		status, resp, err := returnCode.SendCommand("EPRT |1|253.254.255.256|2000|")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
	}

	{ // Bad protocol type: 3
		status, resp, err := returnCode.SendCommand("EPRT |3|::1|2000|")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
	}

	{ // good request but unacceptable ip address
		status, resp, err := returnCode.SendCommand("EPRT |1|::1|2000|")
		require.NoError(t, err)
		require.Equal(t, StatusSyntaxErrorParameters, status, resp)
		require.Contains(t, resp, "Your request does not meet the configured security requirements")
	}

	server.settings.ActiveConnectionsCheck = IPMatchDisabled

	{ // We end-up on a positive note
		status, resp, err := returnCode.SendCommand("EPRT |1|::1|2000|")
		require.NoError(t, err)
		require.Equal(t, StatusOK, status, resp)
	}
}

func TestFailingFileTransfer(t *testing.T) {
	t.Parallel()

	createClientOnServer := func(t *testing.T) (*goftp.Client, *os.File) {
		t.Helper()

		driver := &TestServerDriver{
			Debug: false,
		}

		server := NewTestServerWithTestDriver(t, driver)
		conf := goftp.Config{
			User:     authUser,
			Password: authPass,
		}

		file := createTemporaryFile(t, 1*1024)

		client, err := goftp.DialConfig(conf, server.Addr())
		require.NoError(t, err)
		t.Cleanup(func() { panicOnError(client.Close()) })

		return client, file
	}

	t.Run("on write", func(t *testing.T) {
		t.Parallel()
		c, file := createClientOnServer(t)
		err := c.Store("fail-to-write.bin", file)
		require.Error(t, err)
		require.Contains(t, err.Error(), errFailWrite.Error())
	})

	t.Run("on close", func(t *testing.T) {
		t.Parallel()
		c, file := createClientOnServer(t)
		err := c.Store("fail-to-close.bin", file)
		require.Error(t, err)
		require.Contains(t, err.Error(), errFailClose.Error())
	})

	t.Run("on seek", func(t *testing.T) {
		t.Parallel()
		client, _ := createClientOnServer(t)
		initialData := []byte("initial data")
		appendFile, err := os.CreateTemp("", "ftpserver")
		require.NoError(t, err)

		_, err = appendFile.Write(initialData)
		require.NoError(t, err)

		err = client.Store("fail-to-seek.bin", appendFile)
		require.NoError(t, err)

		err = appendFile.Close()
		require.NoError(t, err)

		appendFile, err = os.OpenFile(appendFile.Name(), os.O_APPEND|os.O_WRONLY, 0600)
		require.NoError(t, err)

		data := []byte("some more data")
		_, err = io.Copy(appendFile, bytes.NewReader(data))
		require.NoError(t, err)
		info, err := appendFile.Stat()
		require.NoError(t, err)
		require.Equal(t, int64(len(initialData)+len(data)), info.Size())
		_, err = client.TransferFromOffset("fail-to-seek.bin", nil, appendFile, int64(len(initialData)))
		require.Error(t, err)
		require.Contains(t, err.Error(), errFailSeek.Error())
		err = appendFile.Close()
		require.NoError(t, err)
	})

	t.Run("check for sync", func(t *testing.T) {
		t.Parallel()
		c, file := createClientOnServer(t)
		require.NoError(t, c.Store("ok", file))
	})
}

func TestTransferErrorReplies(t *testing.T) {
	t.Parallel()

	cases := []struct {
		path    string
		code    int
		message string
	}{
		{"fail-to-write.bin", StatusActionNotTaken, "Issue during transfer: " + errFailWrite.Error()},
		{"quota-exceeded.bin", StatusActionAborted, "Could not access file: " + ErrStorageExceeded.Error()},
	}

	for _, testCase := range cases {
		t.Run(testCase.path, func(t *testing.T) {
			t.Parallel()

			_, client := dialTransferErrorServer(t)

			defer func() { require.NoError(t, client.Close()) }()

			// Unlike Store, TransferFromOffset doesn't retry
			_, err := client.TransferFromOffset(testCase.path, nil, bytes.NewReader(make([]byte, 1024)), 0)

			var ftpErr goftp.Error
			require.ErrorAs(t, err, &ftpErr)
			require.Equal(t, testCase.code, ftpErr.Code())
			require.Equal(t, testCase.message, ftpErr.Message())
		})
	}
}

// TestFileTransferErrorNotification covers the contract documented on the
// FileTransferError interface: TransferError is called before Close when the
// transfer is interrupted, and is NOT called for a clean completion. This is
// the recommended way for drivers to detect upload interruptions (issue #635).
func TestFileTransferErrorNotification(t *testing.T) {
	t.Parallel()

	t.Run("clean upload does not trigger TransferError", testTransferErrorCleanUpload)
	t.Run("write error triggers TransferError before Close", testTransferErrorOnWriteFailure)
	t.Run("ABOR mid-upload triggers TransferError", testTransferErrorOnABOR)
	t.Run("dropped connection mid-upload triggers TransferError", testTransferErrorOnDroppedConn)
}

// dialTransferErrorServer spins up a test server with a TestServerDriver that
// tracks the files it hands out, so tests can inspect errTransfer afterwards.
func dialTransferErrorServer(t *testing.T) (*TestServerDriver, *goftp.Client) {
	t.Helper()

	driver := &TestServerDriver{Debug: false}
	server := NewTestServerWithTestDriver(t, driver)
	client, err := goftp.DialConfig(goftp.Config{
		User:     authUser,
		Password: authPass,
	}, server.Addr())
	require.NoError(t, err)

	return driver, client
}

func testTransferErrorCleanUpload(t *testing.T) {
	t.Parallel()

	driver, client := dialTransferErrorServer(t)

	defer func() { require.NoError(t, client.Close()) }()

	file := createTemporaryFile(t, 1*1024)
	require.NoError(t, client.Store("ok.bin", file))

	tf := driver.getTransferFile("/ok.bin")
	require.NotNil(t, tf, "test driver should have tracked the upload file")
	require.NoError(t, tf.getErrTransfer(), "TransferError must not fire on a clean upload")
}

func testTransferErrorOnWriteFailure(t *testing.T) {
	t.Parallel()

	driver, client := dialTransferErrorServer(t)

	defer func() { require.NoError(t, client.Close()) }()

	file := createTemporaryFile(t, 1*1024)
	require.Error(t, client.Store("fail-to-write.bin", file))

	tf := driver.getTransferFile("/fail-to-write.bin")
	require.NotNil(t, tf, "test driver should have tracked the upload file")
	require.Error(t, tf.getErrTransfer(), "TransferError must fire when the file write fails")
}

func testTransferErrorOnABOR(t *testing.T) {
	t.Parallel()

	driver, client := dialTransferErrorServer(t)

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	// "delay-io" makes each write sleep 500ms, giving us room to ABOR
	// while the transfer is in flight.
	fileName := "/delay-io-abort.bin"

	dcGetter, err := raw.PrepareDataConn()
	require.NoError(t, err)

	require.NoError(t, raw.SendCommandNoWaitResponse("STOR %s", fileName))

	returnCode, _, err := raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode)

	dataConn, err := dcGetter()
	require.NoError(t, err)

	// Push a chunk so the server's io.Copy enters the slow Write path.
	_, err = dataConn.Write(bytes.Repeat([]byte("x"), 1024))
	require.NoError(t, err)

	returnCode, _, err = raw.SendCommand("%s", getABORCmd())
	require.NoError(t, err)
	require.Equal(t, StatusTransferAborted, returnCode)

	returnCode, _, err = raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode)

	require.NoError(t, dataConn.Close())

	// NOOP is serialized behind the transfer goroutine (transferWg.Wait),
	// so a successful NOOP response guarantees the STOR goroutine has
	// finished and TransferError/Close have already run.
	returnCode, _, err = raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode)

	tf := driver.getTransferFile(fileName)
	require.NotNil(t, tf, "test driver should have tracked the upload file")
	require.Error(t, tf.getErrTransfer(), "TransferError must fire on an ABOR-interrupted upload")
}

// testTransferErrorOnDroppedConn reproduces the scenario from issue #635: a
// client (e.g. FileZilla) is in the middle of an upload and the whole
// connection goes away - the process is killed, the network drops, etc. The
// server detects the broken data connection and must report it through
// TransferError so the driver can discard the partial file instead of treating
// it as a finished upload.
func testTransferErrorOnDroppedConn(t *testing.T) {
	t.Parallel()

	driver, client := dialTransferErrorServer(t)

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	// "delay-io" makes each write sleep 500ms, so the server is still
	// inside io.Copy when we tear the connection down.
	fileName := "/delay-io-dropped.bin"

	dcGetter, err := raw.PrepareDataConn()
	require.NoError(t, err)

	require.NoError(t, raw.SendCommandNoWaitResponse("STOR %s", fileName))

	returnCode, _, err := raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode)

	dataConn, err := dcGetter()
	require.NoError(t, err)

	_, err = dataConn.Write(bytes.Repeat([]byte("x"), 1024))
	require.NoError(t, err)

	// Tear everything down without an ABOR or a clean end-of-transfer:
	// this mimics a client that simply vanishes mid-upload.
	require.NoError(t, dataConn.Close())
	require.NoError(t, raw.Close())
	require.NoError(t, client.Close())

	// The transfer runs in its own goroutine; once the server notices the
	// broken connection it calls TransferError before closing the file.
	tf := driver.getTransferFile(fileName)
	require.NotNil(t, tf, "test driver should have tracked the upload file")
	require.Eventually(t, func() bool {
		return tf.getErrTransfer() != nil
	}, 5*time.Second, 10*time.Millisecond,
		"TransferError must fire when the connection drops mid-upload")
}

func TestAPPEExistingFile(t *testing.T) {
	driver := &TestServerDriver{
		Debug: false,
	}
	server := NewTestServerWithTestDriver(t, driver)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	file := createTemporaryFile(t, 1*1024)
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err)

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	fileName := filepath.Base(file.Name())

	err = client.Store(fileName, file)
	require.NoError(t, err)

	_, err = file.Seek(0, io.SeekEnd)
	require.NoError(t, err)

	data := []byte("some more data")
	_, err = file.Write(data)
	require.NoError(t, err)

	_, err = file.Seek(1024, io.SeekStart)
	require.NoError(t, err)

	ftpUploadWithRawConnection(t, raw, file, fileName, &ftpUploadOptions{appendFile: true})

	info, err := client.Stat(fileName)
	require.NoError(t, err)
	require.Equal(t, int64(1024+len(data)), info.Size())

	localHash := hashFile(t, file)
	remoteHash := ftpDownloadAndHash(t, client, fileName)
	require.Equal(t, localHash, remoteHash)
}

func TestAPPENewFile(t *testing.T) {
	driver := &TestServerDriver{
		Debug: false,
	}
	server := NewTestServerWithTestDriver(t, driver)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	file := createTemporaryFile(t, 1*1024)
	_, err := file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err)

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	fileName := filepath.Base(file.Name())

	ftpUploadWithRawConnection(t, raw, file, fileName, &ftpUploadOptions{appendFile: true})

	localHash := hashFile(t, file)
	remoteHash := ftpDownloadAndHash(t, client, fileName)
	require.Equal(t, localHash, remoteHash)
}

func TestTransfersFromOffset(t *testing.T) {
	driver := &TestServerDriver{
		Debug: false,
	}
	server := NewTestServerWithTestDriver(t, driver)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	file := createTemporaryFile(t, 1*1024)
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err)

	defer func() { require.NoError(t, client.Close()) }()

	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	err = client.Store("file", file)
	require.NoError(t, err)

	_, err = file.Seek(0, io.SeekEnd)
	require.NoError(t, err)

	data := []byte("some more data")
	_, err = file.Write(data)
	require.NoError(t, err)

	_, err = file.Seek(1024, io.SeekStart)
	require.NoError(t, err)

	_, err = client.TransferFromOffset("file", nil, file, 1024)
	require.NoError(t, err)

	info, err := client.Stat("file")
	require.NoError(t, err)
	require.Equal(t, int64(1024+len(data)), info.Size())

	localHash := hashFile(t, file)
	remoteHash := ftpDownloadAndHash(t, client, "file")
	require.Equal(t, localHash, remoteHash)

	// finally test a partial RETR
	buf := bytes.NewBuffer(nil)
	_, err = client.TransferFromOffset("file", buf, nil, 1024)
	require.NoError(t, err)
	require.Equal(t, string(data), buf.String())
}

func TestBasicABOR(t *testing.T) {
	server := NewTestServer(t, false)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	returnCode, _, err := raw.SendCommand("EPSV")
	require.NoError(t, err)
	require.Equal(t, StatusEnteringEPSV, returnCode)

	returnCode, _, err = raw.SendCommand("%s", getABORCmd())
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode)

	// verify we are in sync
	returnCode, _, err = raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode)

	_, err = raw.PrepareDataConn()
	require.NoError(t, err)

	returnCode, _, err = raw.SendCommand("NLST")
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode)

	returnCode, _, err = raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode)

	// test ABOR cmd without special attention chars
	returnCode, _, err = raw.SendCommand("ABOR")
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode)

	// verify we are in sync
	returnCode, _, err = raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode)
}

func TestTransferABOR(t *testing.T) {
	t.Run("passive-mode", func(t *testing.T) {
		server := NewTestServer(t, false)
		server.settings.PassiveTransferPortRange = &PortRange{
			Start: 49152,
			End:   65535,
		}
		conf := goftp.Config{
			User:     authUser,
			Password: authPass,
		}
		client, err := goftp.DialConfig(conf, server.Addr())
		require.NoError(t, err, "Couldn't connect")

		defer func() { require.NoError(t, client.Close()) }()

		aborTransfer(t, client)
	})

	t.Run("active-mode", func(t *testing.T) {
		server := NewTestServer(t, false)
		conf := goftp.Config{
			User:            authUser,
			Password:        authPass,
			ActiveTransfers: true,
		}
		server.settings.ActiveTransferPortNon20 = true
		client, err := goftp.DialConfig(conf, server.Addr())
		require.NoError(t, err, "Couldn't connect")

		defer func() { require.NoError(t, client.Close()) }()

		aborTransfer(t, client)
	})
}

func TestABORWithoutOpenTransfer(t *testing.T) {
	server := NewTestServer(t, true)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	file := createTemporaryFile(t, 1*1024)
	err = client.Store("file.bin", file)
	require.NoError(t, err)

	err = client.Rename("file.bin", "delay-io-fail-to-seek.bin")
	require.NoError(t, err)

	_, err = client.Mkdir("delay-io-fail-to-readdir")
	require.NoError(t, err)

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	_, err = file.Seek(1, io.SeekStart)
	require.NoError(t, err)

	returnCode, response, err := raw.SendCommand("REST 1")
	require.NoError(t, err)
	require.Equal(t, StatusFileActionPending, returnCode, response)

	for _, cmd := range []string{
		"RETR delay-io-fail-to-seek.bin", "LIST delay-io-fail-to-readdir",
		"NLST delay-io-fail-to-readdir", "MLSD delay-io-fail-to-readdir",
	} {
		_, err = raw.PrepareDataConn()
		require.NoError(t, err)

		err = raw.SendCommandNoWaitResponse("%s", cmd)
		require.NoError(t, err)

		returnCode, response, err = raw.SendCommand("%s", getABORCmd())
		require.NoError(t, err)
		require.Equal(t, StatusClosingDataConn, returnCode, response)
		require.Equal(t, "ABOR successful; closing transfer connection", response)

		// verify we are in sync
		returnCode, _, err = raw.SendCommand("NOOP")
		require.NoError(t, err)
		require.Equal(t, StatusOK, returnCode)
	}

	returnCode, _, err = raw.SendCommand("QUIT")
	require.NoError(t, err)
	require.Equal(t, StatusClosingControlConn, returnCode)
}

func TestABORBeforeOpenTransfer(t *testing.T) {
	t.Run("passive-mode", func(t *testing.T) {
		server := NewTestServer(t, false)
		conf := goftp.Config{
			User:     authUser,
			Password: authPass,
		}
		server.settings.ActiveTransferPortNon20 = true
		client, err := goftp.DialConfig(conf, server.Addr())
		require.NoError(t, err, "Couldn't connect")

		defer func() { require.NoError(t, client.Close()) }()

		aborBeforeOpenTransfer(t, client)
	})

	t.Run("active-mode", func(t *testing.T) {
		server := NewTestServer(t, false)
		conf := goftp.Config{
			User:            authUser,
			Password:        authPass,
			ActiveTransfers: true,
		}
		server.settings.ActiveTransferPortNon20 = true
		client, err := goftp.DialConfig(conf, server.Addr())
		require.NoError(t, err, "Couldn't connect")

		defer func() { require.NoError(t, client.Close()) }()

		aborBeforeOpenTransfer(t, client)
	})
}

func aborTransfer(t *testing.T, client *goftp.Client) {
	t.Helper()

	file := createTemporaryFile(t, 1*1024)
	err := client.Store("file.bin", file)
	require.NoError(t, err)

	err = client.Rename("file.bin", "delay-io.bin")
	require.NoError(t, err)

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	_, err = raw.PrepareDataConn()
	require.NoError(t, err)

	returnCode, response, err := raw.SendCommand("RETR delay-io.bin")
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode, response)
	require.Equal(t, "Using transfer connection", response)

	returnCode, response, err = raw.SendCommand(cmdSTAT)
	require.NoError(t, err)
	require.Equal(t, StatusSystemStatus, returnCode, response)
	require.Contains(t, response, "RETR delay-io.bin")
	require.NotContains(t, response, "Using transfer connection")
	require.NotContains(t, response, "Closing transfer connection")

	returnCode, response, err = raw.SendCommand("%s", getABORCmd())
	require.NoError(t, err)
	require.Equal(t, StatusTransferAborted, returnCode, response)
	require.Equal(t, "Connection closed; transfer aborted", response)

	returnCode, response, err = raw.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode, response)
	require.Equal(t, "ABOR successful; closing transfer connection", response)

	// verify we are in sync
	returnCode, _, err = raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode)
}

func aborBeforeOpenTransfer(t *testing.T, client *goftp.Client) {
	t.Helper()

	file := createTemporaryFile(t, 1*1024)
	err := client.Store("file.bin", file)
	require.NoError(t, err)

	err = client.Rename("file.bin", "delay-io.bin")
	require.NoError(t, err)

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	_, err = file.Seek(1, io.SeekStart)
	require.NoError(t, err)

	returnCode, response, err := raw.SendCommand("REST 1")
	require.NoError(t, err)
	require.Equal(t, StatusFileActionPending, returnCode, response)

	_, err = raw.PrepareDataConn()
	require.NoError(t, err)

	err = raw.SendCommandNoWaitResponse("RETR delay-io.bin")
	require.NoError(t, err)

	returnCode, response, err = raw.SendCommand("%s", getABORCmd())
	require.NoError(t, err)
	require.Equal(t, StatusClosingDataConn, returnCode, response)
	require.Equal(t, "ABOR successful; closing transfer connection", response)

	// verify we are in sync
	returnCode, _, err = raw.SendCommand("NOOP")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode)
}

func TestASCIITransfers(t *testing.T) {
	s := NewTestServer(t, false)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, s.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	file, err := os.CreateTemp("", "ftpserver")
	require.NoError(t, err)

	contents := []byte("line1\r\n\r\nline3\r\n,line4")
	_, err = file.Write(contents)
	require.NoError(t, err)

	defer func() { require.NoError(t, file.Close()) }()

	rc, response, err := raw.SendCommand("TYPE A")
	require.NoError(t, err)
	require.Equal(t, StatusOK, rc, response)

	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	ftpUploadWithRawConnection(t, raw, file, "file.txt", nil)

	files, err := client.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, files, 1)

	if runtime.GOOS != "windows" {
		require.Equal(t, int64(len(contents)-3), files[0].Size())
	} else {
		require.Equal(t, int64(len(contents)), files[0].Size())
	}

	remoteHash := ftpDownloadAndHashWithRawConnection(t, raw, "file.txt", nil)
	localHash := hashFile(t, file)
	require.Equal(t, localHash, remoteHash)
}

func TestASCIITransfersInvalidFiles(t *testing.T) {
	s := NewTestServer(t, false)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	c, err := goftp.DialConfig(conf, s.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, c.Close()) }()

	raw, err := c.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	file, err := os.CreateTemp("", "ftpserver")
	require.NoError(t, err)

	defer func() { require.NoError(t, file.Close()) }()

	buf := make([]byte, 1024*1024)
	for j := range buf {
		buf[j] = 65
	}

	_, err = file.Write(buf)
	require.NoError(t, err)

	localHash := hashFile(t, file)

	rc, response, err := raw.SendCommand("TYPE A")
	require.NoError(t, err)
	require.Equal(t, StatusOK, rc, response)

	ftpUploadWithRawConnection(t, raw, file, "file.bin", nil)

	remoteHash := ftpDownloadAndHashWithRawConnection(t, raw, "file.bin", nil)
	require.Equal(t, localHash, remoteHash)
}

func TestASCIITransfersWithConversionDisabled(t *testing.T) {
	driver := &TestServerDriver{
		Settings: &Settings{DisableASCIIConversion: true},
	}
	s := NewTestServerWithTestDriver(t, driver)
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, s.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	file, err := os.CreateTemp("", "ftpserver")
	require.NoError(t, err)

	defer func() { require.NoError(t, file.Close()) }()

	// A mix of CRLF and lone LF that the converter would normally rewrite.
	contents := []byte("line1\r\n\r\nline3\r\n,line4\nline5")
	_, err = file.Write(contents)
	require.NoError(t, err)

	returnCode, response, err := raw.SendCommand("TYPE A")
	require.NoError(t, err)
	require.Equal(t, StatusOK, returnCode, response)

	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	ftpUploadWithRawConnection(t, raw, file, "file.txt", nil)

	// On disk size must match the input exactly: no \r stripping on upload.
	files, err := client.ReadDir("/")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, int64(len(contents)), files[0].Size())

	// SIZE must be allowed in ASCII mode when conversion is disabled.
	returnCode, response, err = raw.SendCommand("SIZE file.txt")
	require.NoError(t, err)
	require.Equal(t, StatusFileStatus, returnCode, response)
	require.Equal(t, strconv.Itoa(len(contents)), response)

	// Round-trip hash must match: no line-ending mangling on download either.
	remoteHash := ftpDownloadAndHashWithRawConnection(t, raw, "file.txt", nil)
	localHash := hashFile(t, file)
	require.Equal(t, localHash, remoteHash)
}

func TestPASVWrappedListenerError(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug:              true,
		errPassiveListener: os.ErrClosed,
	})
	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	_, err = client.ReadDir("/")
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "421-Could not listen for passive connection")
	}
}

func TestPASVPublicIPResolver(t *testing.T) {
	server := NewTestServer(t, false)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	server.settings.PublicHost = ""
	server.settings.PublicIPResolver = func(_ ClientContext) (string, error) {
		return "127.0.0", nil
	}
	// we crash if the PublicIPResolver returns an invalid IP, this must be fixed outside the lib
	returnCode, resp, err := raw.SendCommand("PASV")
	require.NoError(t, err)
	require.Equal(t, StatusServiceNotAvailable, returnCode)
	require.Contains(t, resp, "invalid passive IP")

	server.settings.PublicIPResolver = func(_ ClientContext) (string, error) {
		return "", errConnectionNotAllowed
	}

	returnCode, resp, err = raw.SendCommand("PASV")
	require.NoError(t, err)
	require.Equal(t, StatusServiceNotAvailable, returnCode)
	require.Contains(t, resp, "couldn't fetch public IP")
}

func newTestPassiveTransferHandler(t *testing.T, listener net.Listener) *passiveTransferHandler {
	t.Helper()

	cltHandler := &clientHandler{
		conn: &testNetConn{
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 21},
		},
		server: &FtpServer{
			settings: &Settings{
				PasvConnectionsCheck:   IPMatchRequired,
				ActiveConnectionsCheck: IPMatchRequired,
			},
		},
	}

	return &passiveTransferHandler{
		listener:      listener,
		settings:      cltHandler.server.settings,
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)), //nolint:sloglint // DiscardHandler requires Go 1.23+
		checkDataConn: cltHandler.checkDataConnectionRequirement,
	}
}

func TestPASVConnectionWait(t *testing.T) {
	invalidConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: nil, Port: 21}} // invalid IP
	transferHandler := newTestPassiveTransferHandler(t, &testNetListener{conns: []net.Conn{invalidConn}})

	_, err := transferHandler.ConnectionWait(time.Second)
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "invalid remote IP")
	}

	assert.True(t, invalidConn.closed, "the rejected connection must be closed")

	validConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 21}}
	transferHandler.listener = &testNetListener{conns: []net.Conn{validConn}}

	conn, err := transferHandler.ConnectionWait(time.Second)
	require.NoError(t, err)
	require.Same(t, validConn, conn)

	// the accepted connection is kept for the transfer
	conn, err = transferHandler.ConnectionWait(time.Second)
	require.NoError(t, err)
	require.Same(t, validConn, conn)

	require.NoError(t, transferHandler.Close())
	assert.True(t, validConn.closed)
}

func TestPASVConnectionWaitSkipsNonMatchingIP(t *testing.T) {
	foreignConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2121}}
	invalidConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: nil, Port: 2121}}
	clientConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2121}}

	transferHandler := newTestPassiveTransferHandler(t, &testNetListener{
		conns: []net.Conn{foreignConn, invalidConn, clientConn},
	})

	conn, err := transferHandler.ConnectionWait(time.Second)
	require.NoError(t, err)
	require.Same(t, clientConn, conn)
	assert.True(t, foreignConn.closed, "the connection from a foreign IP must be closed")
	assert.True(t, invalidConn.closed, "the connection with an invalid IP must be closed")
	assert.False(t, clientConn.closed)
}

func TestPASVConnectionWaitOnlyNonMatchingIP(t *testing.T) {
	t.Run("listener error", func(t *testing.T) {
		foreignConns := []*testNetConn{
			{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2121}},
			{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 2121}},
		}
		listener := &testNetListener{conns: []net.Conn{foreignConns[0], foreignConns[1]}}
		transferHandler := newTestPassiveTransferHandler(t, listener)

		_, err := transferHandler.ConnectionWait(time.Second)
		require.Error(t, err)
		require.Equal(t, "data connection security requirements not met", err.Error())

		for _, conn := range foreignConns {
			assert.True(t, conn.closed)
		}

		conn, err := transferHandler.ConnectionWait(time.Second)
		require.Error(t, err)
		require.Nil(t, conn)
	})

	t.Run("deadline", func(t *testing.T) {
		foreignConn := &testNetConn{remoteAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 2121}}
		// the listener yields the foreign connection forever: only the deadline stops the wait
		transferHandler := newTestPassiveTransferHandler(t, &testNetListener{conn: foreignConn})

		start := time.Now()
		_, err := transferHandler.ConnectionWait(100 * time.Millisecond)
		require.Error(t, err)
		require.Equal(t, "data connection security requirements not met", err.Error())
		require.Less(t, time.Since(start), 5*time.Second)
		assert.True(t, foreignConn.closed)

		foreignConn.closed = false
		conn, err := transferHandler.ConnectionWait(100 * time.Millisecond)
		require.Error(t, err)
		require.Nil(t, conn)
		assert.True(t, foreignConn.closed)
	})
}

// requireRawCommand sends a command and checks its return code
func requireRawCommand(t *testing.T, raw goftp.RawConn, command string, expectedCode int) string {
	t.Helper()

	returnCode, response, err := raw.SendCommand("%s", command)
	require.NoError(t, err)
	require.Equal(t, expectedCode, returnCode, response)

	return response
}

// dialPassive sends PASV and connects to the passive port from the control IP
func dialPassive(t *testing.T, raw goftp.RawConn) net.Conn {
	t.Helper()

	response := requireRawCommand(t, raw, "PASV", StatusEnteringPASV)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	dataConn, err := dialer.DialContext(t.Context(), "tcp",
		fmt.Sprintf("127.0.0.1:%d", getPortFromPASVResponse(t, response)))
	require.NoError(t, err)

	return dataConn
}

// A failed transfer must not leave its data connection behind for the next transfer command
func TestPASVFailedTransferIsNotReused(t *testing.T) {
	req := require.New(t)
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: true,
		TLS:   true,
	})

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec
		},
		TLSMode: goftp.TLSExplicit,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	req.NoError(err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	ftpUpload(t, client, createTemporaryFile(t, 1024), "file.bin")

	raw, err := client.OpenRawConn()
	req.NoError(err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	requireRawCommand(t, raw, "PROT C", StatusOK)

	dataConn := dialPassive(t, raw)

	defer func() { require.NoError(t, dataConn.Close()) }()

	requireRawCommand(t, raw, "PROT P", StatusOK)

	// the data connection is in clear while PROT P is in force: refused
	response := requireRawCommand(t, raw, "RETR file.bin", StatusCannotOpenDataConnection)
	req.Equal(errProtMismatch.Error(), response)

	// the refused connection was closed by the server
	req.NoError(dataConn.SetReadDeadline(time.Now().Add(5 * time.Second)))
	_, err = dataConn.Read(make([]byte, 1))
	req.ErrorIs(err, io.EOF)

	// without a new PASV, there is no transfer connection left to reuse
	response = requireRawCommand(t, raw, "RETR file.bin", StatusActionNotTaken)
	req.Equal(errNoTransferConnection.Error(), response)

	// positive control: a new PASV from the control IP works
	requireRawCommand(t, raw, "PROT C", StatusOK)

	controlConn := dialPassive(t, raw)

	requireRawCommand(t, raw, "RETR file.bin", StatusFileStatusOK)

	data, err := io.ReadAll(controlConn)
	req.NoError(err)
	req.Len(data, 1024)
	req.NoError(controlConn.Close())

	returnCode, response, err := raw.ReadResponse()
	req.NoError(err)
	req.Equal(StatusClosingDataConn, returnCode, response)
}

// On Mac Os X, this requires to issue the following command:
// sudo ifconfig lo0 alias 127.0.1.1 up
func TestPASVIPMatch(t *testing.T) {
	// Check if 127.0.1.1 is available before running the test
	testAddr := &net.TCPAddr{IP: net.ParseIP("127.0.1.1"), Port: 0}
	if _, err := net.DialTCP("tcp", testAddr, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 22}); err != nil {
		t.Skip("Skipping test: 127.0.1.1 not available. Run 'sudo ifconfig lo0 alias 127.0.1.1 up' to enable this test.")
	}

	server := NewTestServer(t, false)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", server.Addr())
	require.NoError(t, err)

	defer func() {
		err = conn.Close()
		require.NoError(t, err)
	}()

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	require.NoError(t, err)

	resp := string(buf[:n])
	require.Equal(t, "220 TEST Server\r\n", resp)

	loginConnection(t, conn)

	for _, mode := range []DataConnectionRequirement{IPMatchRequired, IPMatchDisabled} {
		server.settings.PasvConnectionsCheck = mode

		_, err = conn.Write([]byte("PASV\r\n"))
		require.NoError(t, err)

		readBytes, err := conn.Read(buf)
		require.NoError(t, err)

		resp := string(buf[:readBytes])
		port := getPortFromPASVResponse(t, resp)
		assert.NotEqual(t, 0, port)

		_, err = conn.Write([]byte("LIST\r\n"))
		require.NoError(t, err)

		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		// now dial from 127.0.1.1 instead of 127.0.0.1
		dialer := net.Dialer{
			LocalAddr: &net.TCPAddr{
				IP:   net.ParseIP("127.0.1.1"),
				Port: 0,
			},
			Timeout: 5 * time.Second,
		}
		dataConn, err := dialer.Dial("tcp", addr)
		require.NoError(t, err)

		defer func() {
			err = dataConn.Close()
			assert.NoError(t, err)
		}()

		readBytes, err = conn.Read(buf)
		require.NoError(t, err)

		resp = string(buf[:readBytes])

		if mode == IPMatchRequired {
			require.Equal(t, "425 data connection security requirements not met", strings.TrimSpace(resp))
		} else {
			require.True(t, strings.HasPrefix(resp, "150 Using transfer connection"))
		}
	}
}

func TestPassivePortExhaustion(t *testing.T) {
	server := NewTestServer(t, false)
	server.settings.PassiveTransferPortRange = &PortRange{
		Start: 40000,
		End:   40005,
	}

	client, err := goftp.DialConfig(goftp.Config{
		User:     authUser,
		Password: authPass,
	}, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	for range 20 {
		rc, message, err := raw.SendCommand("PASV")
		require.NoError(t, err)
		require.Equal(t, StatusEnteringPASV, rc, message)
	}
}

func TestPortMappingRange(t *testing.T) {
	// Test PortMappingRange functionality
	portMapping := PortMappingRange{
		ExposedStart:  50000,
		ListenedStart: 60000,
		Count:         10,
	}

	// Test FetchNext method
	exposedPort, listenedPort, ok := portMapping.FetchNext()
	require.True(t, ok)
	require.GreaterOrEqual(t, exposedPort, 50000)
	require.Less(t, exposedPort, 50010)
	require.GreaterOrEqual(t, listenedPort, 60000)
	require.Less(t, listenedPort, 60010)
	require.Equal(t, exposedPort-50000, listenedPort-60000) // Should have same offset

	// Test NumberAttempts method
	require.Equal(t, 10, portMapping.NumberAttempts())

	// Test with server
	server := NewTestServer(t, false)
	server.settings.PassiveTransferPortRange = &portMapping

	client, err := goftp.DialConfig(goftp.Config{
		User:     authUser,
		Password: authPass,
	}, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	// Test PASV command with port mapping
	returnCode, message, err := raw.SendCommand("PASV")
	require.NoError(t, err)
	require.Equal(t, StatusEnteringPASV, returnCode, message)

	// Extract port from PASV response and verify it's in the exposed range
	port := getPortFromPASVResponse(t, message)
	require.GreaterOrEqual(t, port, 50000)
	require.Less(t, port, 50010)

	// Test EPSV command with port mapping as well
	returnCode, message, err = raw.SendCommand("EPSV")
	require.NoError(t, err)
	require.Equal(t, StatusEnteringEPSV, returnCode, message)

	// Extract port from EPSV response and verify it's in the exposed range
	epsvPort := getPortFromEPSVResponse(t, message)
	require.GreaterOrEqual(t, epsvPort, 50000)
	require.Less(t, epsvPort, 50010)
}

func TestPortRangeBackwardCompatibility(t *testing.T) {
	// Test that PortRange still works as PasvPortGetter
	portRange := PortRange{
		Start: 45000,
		End:   45010,
	}

	// Test FetchNext method
	exposedPort, listenedPort, ok := portRange.FetchNext()
	require.True(t, ok)
	require.GreaterOrEqual(t, exposedPort, 45000)
	require.LessOrEqual(t, exposedPort, 45010)
	require.Equal(t, exposedPort, listenedPort) // Should be the same for PortRange

	// Test NumberAttempts method
	require.Equal(t, 11, portRange.NumberAttempts())

	// Test with server to ensure backward compatibility
	server := NewTestServer(t, false)
	server.settings.PassiveTransferPortRange = &portRange

	client, err := goftp.DialConfig(goftp.Config{
		User:     authUser,
		Password: authPass,
	}, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err, "Couldn't open raw connection")

	defer func() { require.NoError(t, raw.Close()) }()

	// Test PASV command
	rc, message, err := raw.SendCommand("PASV")
	require.NoError(t, err)
	require.Equal(t, StatusEnteringPASV, rc, message)

	// Extract port from PASV response and verify it's in the range
	port := getPortFromPASVResponse(t, message)
	require.GreaterOrEqual(t, port, 45000)
	require.LessOrEqual(t, port, 45010)
}

func loginConnection(t *testing.T, conn net.Conn) {
	t.Helper()

	buf := make([]byte, 1024)
	_, err := fmt.Fprintf(conn, "USER %v\r\n", authUser)
	require.NoError(t, err)

	readBytes, err := conn.Read(buf)
	require.NoError(t, err)

	resp := string(buf[:readBytes])
	require.True(t, strings.HasPrefix(resp, "331"))

	_, err = fmt.Fprintf(conn, "PASS %v\r\n", authPass)
	require.NoError(t, err)

	readBytes, err = conn.Read(buf)
	require.NoError(t, err)

	resp = string(buf[:readBytes])
	require.True(t, strings.HasPrefix(resp, "230"))
}

func getPortFromPASVResponse(t *testing.T, resp string) int {
	t.Helper()

	port := 0
	resp = strings.Replace(resp, "227 Entering Passive Mode", "", 1)
	resp = strings.Replace(resp, "(", "", 1)
	resp = strings.Replace(resp, ")", "", 1)
	resp = strings.TrimSpace(resp)
	respParts := strings.Split(resp, ",")
	require.Len(t, respParts, 6)

	for i, part := range respParts[4:6] {
		portOctet, err := strconv.Atoi(part)
		require.NoError(t, err)

		port |= portOctet << (uint(1-i) * 8)
	}

	return port
}

func getPortFromEPSVResponse(t *testing.T, resp string) int {
	t.Helper()

	// EPSV response format: "229 Entering Extended Passive Mode (|||port|)"
	resp = strings.Replace(resp, "229 Entering Extended Passive Mode", "", 1)
	resp = strings.Replace(resp, "(", "", 1)
	resp = strings.Replace(resp, ")", "", 1)
	resp = strings.TrimSpace(resp)

	// Extract port from |||port| format
	parts := strings.Split(resp, "|")
	require.Len(t, parts, 5) // Should be ["", "", "", "port", ""]

	port, err := strconv.Atoi(parts[3])
	require.NoError(t, err)

	return port
}

func TestTransferModeDeflate(t *testing.T) {
	settings := &Settings{
		DeflateCompressionLevel: 5,
		DefaultTransferType:     TransferTypeBinary,
	}
	driver := &TestServerDriver{Debug: true, Settings: settings}
	server := NewTestServerWithTestDriver(t, driver)

	conf := goftp.Config{User: authUser, Password: authPass}
	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	defer func() { require.NoError(t, client.Close()) }()

	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	defer func() { require.NoError(t, raw.Close()) }()

	// Create test file
	contents := []byte("line1\r\n\r\nline3\r\n,line4")
	file, localHash := createTestFileWithHash(t, contents)

	defer func() { require.NoError(t, file.Close()) }()

	// Enable deflate mode
	rc, response, errMode := raw.SendCommand("MODE Z")
	require.NoError(t, errMode)
	require.Equal(t, StatusOK, rc, response)

	t.Run("upload", func(t *testing.T) {
		_, err = file.Seek(0, io.SeekStart)
		require.NoError(t, err)

		ftpUploadWithRawConnection(t, raw, file, "file.txt", &ftpUploadOptions{deflateMode: true})

		files, err := client.ReadDir("/")
		require.NoError(t, err)
		require.Len(t, files, 1)

		// Verify file on server
		fp, err := os.Open(path.Join(driver.serverDir, "file.txt"))
		require.NoError(t, err)

		defer func() { require.NoError(t, fp.Close()) }()

		readContents, err := io.ReadAll(fp)
		require.NoError(t, err)
		require.Equal(t, string(contents), string(readContents))
	})

	t.Run("mode-switching", func(t *testing.T) {
		// Switch to stream mode
		returnCode, response, errMode := raw.SendCommand("MODE S")
		require.NoError(t, errMode)
		require.Equal(t, StatusOK, returnCode, response)

		// Download in stream mode
		writer := bytes.NewBuffer(nil)
		remoteHash := ftpDownloadAndHashWithRawConnection(t, raw, "file.txt", &ftpDownloadOptions{otherWriter: writer})
		require.Equal(t, string(contents), writer.String())
		require.Equal(t, localHash, remoteHash)

		// Switch back to deflate mode
		returnCode, response, errMode = raw.SendCommand("MODE Z")
		require.NoError(t, errMode)
		require.Equal(t, StatusOK, returnCode, response)
	})

	t.Run("download-deflate", func(t *testing.T) {
		writer := bytes.NewBuffer(nil)
		opts := &ftpDownloadOptions{deflateMode: true, otherWriter: writer}
		remoteHash := ftpDownloadAndHashWithRawConnection(t, raw, "file.txt", opts)
		require.Equal(t, string(contents), writer.String())
		require.Equal(t, localHash, remoteHash)
	})

	t.Run("rest-not-allowed", func(t *testing.T) {
		rc, response, errRest := raw.SendCommand("REST 10")
		require.NoError(t, errRest)
		require.Equal(t, StatusSyntaxErrorParameters, rc, response)
		require.Contains(t, response, "deflate mode")
	})
}

func createTestFileWithHash(t *testing.T, contents []byte) (*os.File, string) {
	t.Helper()

	file, err := os.CreateTemp("", "ftpserver")
	require.NoError(t, err)

	_, err = file.Write(contents)
	require.NoError(t, err)

	localHash := hashFile(t, file)

	return file, localHash
}

// TestConnectionCloseDuringTransfer tests the behavior when the control connection is closed
// during an active data transfer in passive mode. This ensures proper cleanup and error handling.
func TestConnectionCloseDuringTransfer(t *testing.T) {
	t.Parallel()

	server := NewTestServer(t, false)

	conf := goftp.Config{
		User:     authUser,
		Password: authPass,
	}

	client, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Couldn't connect")

	// Upload a file first so we have something to download
	file := createTemporaryFile(t, 10*1024*1024) // 10MB file
	err = client.Store("large-file.bin", file)
	require.NoError(t, err, "Failed to upload file")

	// Open a raw connection to have more control
	raw, err := client.OpenRawConn()
	require.NoError(t, err)

	// Prepare data connection
	_, err = raw.PrepareDataConn()
	require.NoError(t, err)

	// Start the RETR command
	returnCode, response, err := raw.SendCommand("RETR large-file.bin")
	require.NoError(t, err)
	require.Equal(t, StatusFileStatusOK, returnCode, response)

	// Give the transfer a moment to start
	time.Sleep(50 * time.Millisecond)

	// Now close the raw connection abruptly during the transfer
	// This simulates a network disconnection or client crash
	err = raw.Close()
	require.NoError(t, err)

	// Close the main client connection as well
	_ = client.Close()
	// We expect an error here since the connection is already closed/broken
	// but we don't want to fail the test - this is expected behavior

	// Give the server time to clean up
	time.Sleep(100 * time.Millisecond)

	// Verify we can establish a new connection and the server is still functional
	newClient, err := goftp.DialConfig(conf, server.Addr())
	require.NoError(t, err, "Server should still be functional after connection close during transfer")

	defer func() {
		err = newClient.Close()
		require.NoError(t, err)
	}()

	// Verify the file is still there and accessible
	_, err = newClient.Stat("large-file.bin")
	require.NoError(t, err, "File should still be accessible after interrupted transfer")
}

func TestPASVThenPORTReleasesPassivePort(t *testing.T) {
	req := require.New(t)
	port := getFreePassivePort(t)
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: true,
		Settings: &Settings{
			ListenAddr:               testServerListenAddr,
			DefaultTransferType:      TransferTypeBinary,
			PassiveTransferPortRange: &PortRange{Start: port, End: port},
		},
	})

	client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
	req.NoError(err)

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { req.NoError(raw.Close()) }()

	for range 3 {
		returnCode, message, errCmd := raw.SendCommand("PASV")
		req.NoError(errCmd)
		req.Equal(StatusEnteringPASV, returnCode, message)

		returnCode, message, errCmd = raw.SendCommand("PORT 127,0,0,1,%d,%d", port/256, port%256)
		req.NoError(errCmd)
		req.Equal(StatusOK, returnCode, message)
	}

	// The one passive port is free again: a passive transfer from another connection works.
	files, err := client.ReadDir("/")
	req.NoError(err)
	req.Empty(files)
}

func TestPASVWrappedListenerErrorReleasesPort(t *testing.T) {
	req := require.New(t)
	port := getFreePassivePort(t)
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug:              true,
		errPassiveListener: os.ErrClosed,
		Settings: &Settings{
			ListenAddr:               testServerListenAddr,
			DefaultTransferType:      TransferTypeBinary,
			PassiveTransferPortRange: &PortRange{Start: port, End: port},
		},
	})

	client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
	req.NoError(err)

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { req.NoError(raw.Close()) }()

	for range 2 {
		returnCode, message, errCmd := raw.SendCommand("PASV")
		req.NoError(errCmd)
		req.Equal(StatusServiceNotAvailable, returnCode, message)
		req.Contains(message, os.ErrClosed.Error())
		req.NotContains(message, ErrNoAvailableListeningPort.Error())
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", fmt.Sprintf(":%d", port))
	req.NoError(err, "the passive port should have been released")
	req.NoError(listener.Close())
}

func TestPASVOverIPv6WithoutPublicHostReleasesPort(t *testing.T) {
	req := require.New(t)

	ipv6Listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available")
	}

	req.NoError(ipv6Listener.Close())

	port := getFreePassivePort(t)
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: true,
		Settings: &Settings{
			ListenAddr:               "[::1]:0",
			DefaultTransferType:      TransferTypeBinary,
			PassiveTransferPortRange: &PortRange{Start: port, End: port},
		},
	})

	client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
	req.NoError(err)

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { req.NoError(raw.Close()) }()

	for range 2 {
		returnCode, message, errCmd := raw.SendCommand("PASV")
		req.NoError(errCmd)
		req.Equal(StatusServiceNotAvailable, returnCode, message)
		req.NotContains(message, ErrNoAvailableListeningPort.Error())
	}

	// EPSV still gets the port: the failed PASV did not keep it.
	returnCode, message, err := raw.SendCommand("EPSV")
	req.NoError(err)
	req.Equal(StatusEnteringEPSV, returnCode, message)
}

// A transfer command that fails before opening the data connection must release the passive port (issue #703)
func TestFailedTransferCommandReleasesPassivePort(t *testing.T) {
	commands := map[string]int{
		"RETR fail-to-open.bin": StatusActionNotTaken,
		"STOR fail-to-open.bin": StatusActionNotTaken,
		"LIST /missing":         StatusFileActionNotTaken,
		"NLST /missing":         StatusFileActionNotTaken,
		"MLSD /missing":         StatusActionNotTaken,
	}

	for command, expectedCode := range commands {
		t.Run(command, func(t *testing.T) {
			req := require.New(t)
			port := getFreePassivePort(t)
			server := NewTestServerWithTestDriver(t, &TestServerDriver{
				Debug: true,
				Settings: &Settings{
					ListenAddr:               testServerListenAddr,
					DefaultTransferType:      TransferTypeBinary,
					PassiveTransferPortRange: &PortRange{Start: port, End: port},
				},
			})

			client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
			req.NoError(err)

			defer func() { panicOnError(client.Close()) }()

			raw, err := client.OpenRawConn()
			req.NoError(err)

			defer func() { req.NoError(raw.Close()) }()

			// an upload gets its data connection before it opens the file
			dataConn := dialPassive(t, raw)

			defer func() { req.NoError(dataConn.Close()) }()

			returnCode, message, err := raw.SendCommand("%s", command)
			req.NoError(err)
			req.Equal(expectedCode, returnCode, message)

			// NOOP waits for the transfer command to be fully handled
			returnCode, message, err = raw.SendCommand("NOOP")
			req.NoError(err)
			req.Equal(StatusOK, returnCode, message)

			listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", fmt.Sprintf(":%d", port))
			req.NoError(err, "the passive port should have been released")
			req.NoError(listener.Close())
		})
	}
}

// An upload that can't get its data connection must leave the existing file as it is (issue #741)
func TestFailedUploadKeepsExistingFile(t *testing.T) {
	const content = "existing content"

	// a port that refuses connections
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	closedAddr, ok := listener.Addr().(*net.TCPAddr)
	require.True(t, ok)
	require.NoError(t, listener.Close())

	eprt := fmt.Sprintf("EPRT |1|127.0.0.1|%d|", closedAddr.Port)

	testCases := map[string]struct {
		prepare      string
		prepareCode  int
		expectedCode int
	}{
		"no PASV or PORT":       {"NOOP", StatusOK, StatusActionNotTaken},
		"client never connects": {"PASV", StatusEnteringPASV, StatusCannotOpenDataConnection}, //nolint:goconst
		"client port is closed": {eprt, StatusOK, StatusCannotOpenDataConnection},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			req := require.New(t)
			driver := &TestServerDriver{
				Debug:    true,
				Settings: &Settings{ActiveTransferPortNon20: true, ConnectionTimeout: 1},
			}
			server := NewTestServerWithTestDriver(t, driver)
			filePath := filepath.Join(driver.serverDir, "file.txt")
			req.NoError(os.WriteFile(filePath, []byte(content), 0o600))

			client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
			req.NoError(err)

			defer func() { panicOnError(client.Close()) }()

			raw, err := client.OpenRawConn()
			req.NoError(err)

			defer func() { req.NoError(raw.Close()) }()

			requireRawCommand(t, raw, testCase.prepare, testCase.prepareCode)
			requireRawCommand(t, raw, "STOR file.txt", testCase.expectedCode)

			data, err := os.ReadFile(filePath) //nolint:gosec // path of the test server
			req.NoError(err)
			req.Equal(content, string(data))

			// positive control: with a data connection, the file is replaced
			dataConn := dialPassive(t, raw)

			requireRawCommand(t, raw, "STOR file.txt", StatusFileStatusOK)

			_, err = dataConn.Write([]byte("new"))
			req.NoError(err)
			req.NoError(dataConn.Close())

			returnCode, response, err := raw.ReadResponse()
			req.NoError(err)
			req.Equal(StatusClosingDataConn, returnCode, response)

			data, err = os.ReadFile(filePath) //nolint:gosec // path of the test server
			req.NoError(err)
			req.Equal("new", string(data))
		})
	}
}

// A PASV that replaces a pending passive transfer must be able to reuse its port (issue #703)
func TestPASVReplacesPendingPassiveTransfer(t *testing.T) {
	req := require.New(t)
	port := getFreePassivePort(t)
	server := NewTestServerWithTestDriver(t, &TestServerDriver{
		Debug: true,
		Settings: &Settings{
			ListenAddr:               testServerListenAddr,
			DefaultTransferType:      TransferTypeBinary,
			PassiveTransferPortRange: &PortRange{Start: port, End: port},
		},
	})

	client, err := goftp.DialConfig(goftp.Config{User: authUser, Password: authPass}, server.Addr())
	req.NoError(err)

	defer func() { panicOnError(client.Close()) }()

	raw, err := client.OpenRawConn()
	req.NoError(err)

	defer func() { req.NoError(raw.Close()) }()

	for _, command := range []string{"PASV", "EPSV", "EPSV", "PASV"} {
		returnCode, message, errCmd := raw.SendCommand("%s", command)
		req.NoError(errCmd)
		req.Contains([]int{StatusEnteringPASV, StatusEnteringEPSV}, returnCode, message)
	}
}
