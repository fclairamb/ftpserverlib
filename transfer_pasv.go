package ftpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
)

// Active/Passive transfer connection handler
type transferHandler interface {
	// Get the connection to transfer data on, canceling ctx stops the wait for it
	Open(ctx context.Context) (net.Conn, error)

	// Close the connection (and any associated resource)
	Close() error

	// Set info about the transfer to return in STAT response
	SetInfo(info string)
	// Info about the transfer to return in STAT response
	GetInfo() string
}

// activeTransferHandler implements the transferHandler interface
var _ transferHandler = (*passiveTransferHandler)(nil)

// Passive connection
type passiveTransferHandler struct {
	listener       net.Listener          // TCP or SSL Listener
	deadlineSetter passiveDeadlineSetter // Listener used to set accept deadlines
	Port           int                   // TCP Port we are listening on
	connection     net.Conn              // TCP Connection established
	settings       *Settings             // Settings
	info           string                // transfer info
	logger         *slog.Logger          // Logger
	// data connection requirement checker
	checkDataConn func(dataConnIP net.IP, channelType DataChannel) error
}

type ipValidationError struct {
	error string
}

func (e *ipValidationError) Error() string {
	return e.error
}

func (c *clientHandler) getCurrentIP() ([]string, error) {
	// Provide our external IP address so the ftp client can connect back to us
	ipParts := c.server.settings.PublicHost

	// If we don't have an IP address, we can take the one that was used for the current connection
	if ipParts == "" {
		// Defer to the user-provided resolver.
		if c.server.settings.PublicIPResolver != nil {
			var err error
			ipParts, err = c.server.settings.PublicIPResolver(c)

			if err != nil {
				return nil, fmt.Errorf("couldn't fetch public IP: %w", err)
			}
		} else {
			ipParts = strings.Split(c.conn.LocalAddr().String(), ":")[0]
		}
	}

	quads := strings.Split(ipParts, ".")
	if len(quads) != 4 {
		c.logger.Warn("Invalid passive IP", "IP", ipParts)

		return nil, &ipValidationError{error: fmt.Sprintf("invalid passive IP %#v", ipParts)}
	}

	return quads, nil
}

// ErrNoAvailableListeningPort is returned when no port could be found to accept incoming connection
var ErrNoAvailableListeningPort = errors.New("could not find any port to listen to")

const (
	portSearchMinAttempts = 10
	portSearchMaxAttempts = 1000
)

func getPassivePortCandidates(portMapping PasvPortGetter) []passivePortCandidate {
	nbAttempts := portMapping.NumberAttempts()

	if nbAttempts < portSearchMinAttempts {
		nbAttempts = portSearchMinAttempts
	} else if nbAttempts > portSearchMaxAttempts {
		nbAttempts = portSearchMaxAttempts
	}

	maxFetches := nbAttempts * 4
	if maxFetches < nbAttempts {
		maxFetches = nbAttempts
	}

	result := make([]passivePortCandidate, 0, nbAttempts)
	tried := make(map[int]struct{}, nbAttempts)

	for i := 0; len(result) < nbAttempts && i < maxFetches; i++ {
		exposedPort, listenedPort, ok := portMapping.FetchNext()
		if !ok {
			break
		}
		if _, ok := tried[listenedPort]; ok {
			continue
		}

		tried[listenedPort] = struct{}{}
		result = append(result, passivePortCandidate{
			exposedPort:  exposedPort,
			listenedPort: listenedPort,
		})
	}

	return result
}

func (c *clientHandler) findListenerWithinPortRange(portMapping PasvPortGetter) (int, *net.TCPListener, error) {
	candidates := getPassivePortCandidates(portMapping)

	for _, candidate := range candidates {
		laddr, errResolve := net.ResolveTCPAddr("tcp", fmt.Sprintf("0.0.0.0:%d", candidate.listenedPort))

		if errResolve != nil {
			c.logger.Error("Problem resolving local port", "err", errResolve, "port", candidate.listenedPort)

			return 0, nil, newNetworkError(fmt.Sprintf("could not resolve port %d", candidate.listenedPort), errResolve)
		}

		tcpListener, errListen := net.ListenTCP("tcp", laddr)
		if errListen == nil {
			return candidate.exposedPort, tcpListener, nil
		}
	}

	c.logger.Warn(
		"Could not find any free port",
		"nbAttempts", len(candidates),
	)

	return 0, nil, ErrNoAvailableListeningPort
}

func (c *clientHandler) handlePASV(_ string) error {
	command := c.GetLastCommand()

	// The previous transfer, if any, is replaced: release its listener first so that its port can be reused
	c.transferMu.Lock()
	c.discardTransfer()
	c.transferMu.Unlock()

	exposedPort, listener, deadlineSetter, err := c.getPassiveListener()

	if err != nil {
		c.logger.Error("Could not listen for passive connection", "err", err)
		c.writeMessage(StatusServiceNotAvailable, fmt.Sprintf("Could not listen for passive connection: %v", err))

		return nil
	}

	// On failure, the listener is released before the error reply is sent: a client reacting to the reply (by
	// retrying, or by binding the port itself) must find the port free.
	listener, errMessage := c.wrapPassiveListener(listener)
	if listener == nil {
		c.writeMessage(StatusServiceNotAvailable, errMessage)

		return nil
	}

	if exposedPort == 0 {
		if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
			exposedPort = tcpAddr.Port
		}
	}
	transferHandler := &passiveTransferHandler{
		listener:       listener,
		deadlineSetter: deadlineSetter,
		Port:           exposedPort,
		settings:       c.server.settings,
		logger:         c.logger,
		checkDataConn:  c.checkDataConnectionRequirement,
	}

	// We should rewrite this part
	if command == "PASV" {
		quads, errIP := c.getCurrentIP()
		if errIP != nil {
			listener.Close() //nolint:errcheck,gosec

			c.writeMessage(StatusServiceNotAvailable, fmt.Sprintf("Could not listen for passive connection: %v", errIP))

			return nil
		}

		c.writePASVReply(quads, transferHandler.Port)
	} else {
		c.writeMessage(StatusEnteringEPSV, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", transferHandler.Port))
	}

	c.transferMu.Lock()
	c.discardTransfer()
	c.transfer = transferHandler
	c.transferMu.Unlock()
	c.setLastDataChannel(DataChannelPassive)

	return nil
}

// wrapPassiveListener applies the driver's wrapper and TLS to a passive listener. On failure, it closes the
// listener, otherwise its port (or the multiplexed reservation) would stay bound until the GC finalizer closes
// it, and returns a nil listener with the error reply to send.
func (c *clientHandler) wrapPassiveListener(listener net.Listener) (net.Listener, string) {
	// A multiplexed reservation comes from a shared listener that was already wrapped
	_, multiplexed := listener.(*passiveReservationListener)

	if wrapper, ok := c.server.driver.(MainDriverExtensionPassiveWrapper); ok && !multiplexed {
		wrapped, err := wrapper.WrapPassiveListener(listener)
		if err != nil {
			c.logger.Error("Could not wrap passive connection", "err", err)
			listener.Close() //nolint:errcheck,gosec

			return nil, fmt.Sprintf("Could not listen for passive connection: %v", err)
		}

		listener = wrapped
	}

	if c.HasTLSForTransfers() || c.server.settings.TLSRequired == ImplicitEncryption {
		tlsConfig, err := c.getTransferTLSConfig()
		if err != nil {
			listener.Close() //nolint:errcheck,gosec

			return nil, fmt.Sprintf("Cannot get a TLS config: %v", err)
		}

		listener = tls.NewListener(listener, tlsConfig)
	}

	return listener, ""
}

func (c *clientHandler) getPassiveListener() (int, net.Listener, passiveDeadlineSetter, error) {
	portMapping := c.server.settings.PassiveTransferPortRange
	if c.server.settings.PassiveTransferPortMultiplexing && portMapping != nil {
		// Without IP matching, the data connection may come from any IP
		if c.server.settings.PasvConnectionsCheck == IPMatchDisabled {
			return c.server.passiveListeners.reserve(nil, portMapping)
		}

		controlConnIP, err := getIPFromRemoteAddr(c.RemoteAddr())
		if err != nil {
			return 0, nil, nil, err
		}

		return c.server.passiveListeners.reserve(controlConnIP, portMapping)
	}

	addr, _ := net.ResolveTCPAddr("tcp", ":0")
	var (
		exposedPort int
		tcpListener *net.TCPListener
		err         error
	)

	if portMapping != nil {
		exposedPort, tcpListener, err = c.findListenerWithinPortRange(portMapping)
	} else {
		tcpListener, err = net.ListenTCP("tcp", addr)
	}
	if err != nil {
		return 0, nil, nil, err
	}

	return exposedPort, tcpListener, tcpListener, nil
}

func (c *clientHandler) writePASVReply(quads []string, port int) {
	portByte1 := port / 256
	portByte2 := port - (portByte1 * 256)

	c.writeMessage(
		StatusEnteringPASV,
		fmt.Sprintf(
			"Entering Passive Mode (%s,%s,%s,%s,%d,%d)",
			quads[0], quads[1], quads[2], quads[3],
			portByte1, portByte2,
		),
	)
}

func (p *passiveTransferHandler) ConnectionWait(wait time.Duration) (net.Conn, error) {
	if p.connection != nil {
		return p.connection, nil
	}

	deadline := time.Now().Add(wait)

	if p.deadlineSetter != nil {
		if err := p.deadlineSetter.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("failed to set deadline: %w", err)
		}
	}

	// A connection that fails the checks is closed and we keep accepting until the deadline: a peer racing
	// the client must neither be served nor block the transfer.
	var rejectErr error

	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if rejectErr != nil {
				return nil, rejectErr
			}

			return nil, fmt.Errorf("failed to accept passive transfer connection: %w", err)
		}

		rejectErr = p.validateConnection(conn)
		if rejectErr == nil {
			p.connection = conn

			return conn, nil
		}

		if errClose := conn.Close(); errClose != nil {
			p.logger.Warn("Problem closing rejected passive connection", "err", errClose)
		}

		if !time.Now().Before(deadline) {
			return nil, rejectErr
		}
	}
}

// validateConnection checks that an accepted passive connection meets the data connection requirements
func (p *passiveTransferHandler) validateConnection(conn net.Conn) error {
	ipAddress, err := getIPFromRemoteAddr(conn.RemoteAddr())
	if err != nil {
		p.logger.Warn("Could get remote passive IP address", "err", err)

		return err
	}

	if err := p.checkDataConn(ipAddress, DataChannelPassive); err != nil {
		// we don't want to expose the full error to the client, we just log it
		p.logger.Warn("Could not validate passive data connection requirement", "err", err)

		return &ipValidationError{error: "data connection security requirements not met"}
	}

	return nil
}

func (p *passiveTransferHandler) GetInfo() string {
	return p.info
}

func (p *passiveTransferHandler) SetInfo(info string) {
	p.info = info
}

func (p *passiveTransferHandler) Open(ctx context.Context) (net.Conn, error) {
	timeout := time.Duration(time.Second.Nanoseconds() * int64(p.settings.ConnectionTimeout))

	return p.accept(ctx, timeout)
}

// acceptNext closes the refused data connection and waits for the next one until the deadline of ctx
func (p *passiveTransferHandler) acceptNext(ctx context.Context) (net.Conn, error) {
	if err := p.connection.Close(); err != nil {
		p.logger.Warn("Problem closing refused passive connection", "err", err)
	}

	p.connection = nil
	deadline, _ := ctx.Deadline()

	return p.accept(ctx, time.Until(deadline))
}

func (p *passiveTransferHandler) accept(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	// Closing the listener is the only way to stop a pending Accept
	stop := context.AfterFunc(ctx, func() { _ = p.listener.Close() })
	defer stop()

	return p.ConnectionWait(timeout)
}

// Closing only the client connection is not supported at that time
func (p *passiveTransferHandler) Close() error {
	if p.listener != nil {
		if err := p.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			p.logger.Warn("Problem closing passive listener", "err", err)
		}
	}

	if p.connection != nil {
		if err := p.connection.Close(); err != nil {
			p.logger.Warn(
				"Problem closing passive connection", "err", err)
		}
	}

	return nil
}
