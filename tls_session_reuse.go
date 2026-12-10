package ftpserver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"
)

var (
	errTLSSessionNotReused         = errors.New("TLS session reuse required")
	errTLSSessionReuseConfig       = errors.New("TLS session reuse can't be required with this TLS config")
	errTLSSessionReuseNoControlTLS = errors.New("TLS session reuse requires TLS on the control connection")
)

// newTLSSessionReuseConfigs returns a client's control and data connection TLS configs, with a ticket key of their own
func newTLSSessionReuseConfigs(base *tls.Config) (*tls.Config, *tls.Config, error) {
	switch {
	case base.SessionTicketsDisabled:
		return nil, nil, fmt.Errorf("%w: session tickets are disabled", errTLSSessionReuseConfig)
	case base.GetConfigForClient != nil:
		return nil, nil, fmt.Errorf("%w: GetConfigForClient is set", errTLSSessionReuseConfig)
	case base.WrapSession != nil || base.UnwrapSession != nil:
		return nil, nil, fmt.Errorf("%w: WrapSession or UnwrapSession is set", errTLSSessionReuseConfig)
	}

	var key [32]byte

	_, _ = rand.Read(key[:]) // never fails since Go 1.24

	control := base.Clone()
	control.SetSessionTicketKeys([][32]byte{key})

	transfer := base.Clone()
	transfer.SetSessionTicketKeys([][32]byte{key})

	verify := base.VerifyConnection
	transfer.VerifyConnection = func(state tls.ConnectionState) error {
		if !state.DidResume {
			return errTLSSessionNotReused
		}

		if verify != nil {
			return verify(state)
		}

		return nil
	}

	// TLS 1.3 sends tickets before VerifyConnection runs: a refused peer must not get one
	transfer.WrapSession = func(state tls.ConnectionState, session *tls.SessionState) ([]byte, error) {
		if !state.DidResume {
			return nil, errTLSSessionNotReused
		}

		return transfer.EncryptTicket(state, session)
	}

	return control, transfer, nil
}

// getControlTLSConfig returns the TLS config for AUTH TLS and prepares the one of the data connections
func (c *clientHandler) getControlTLSConfig() (*tls.Config, error) {
	tlsConfig, err := c.getTLSConfig()
	if err != nil || c.server.settings.TLSSessionReuse != TLSSessionReuseRequired {
		return tlsConfig, err
	}

	control, transfer, err := newTLSSessionReuseConfigs(tlsConfig)
	if err != nil {
		return nil, err
	}

	c.transferTLSConfig = transfer

	return control, nil
}

// getTransferTLSConfig returns the TLS config for the data connections
func (c *clientHandler) getTransferTLSConfig() (*tls.Config, error) {
	if c.server.settings.TLSSessionReuse != TLSSessionReuseRequired {
		return c.getTLSConfig()
	}

	if c.transferTLSConfig == nil {
		return nil, errTLSSessionReuseNoControlTLS
	}

	return c.transferTLSConfig, nil
}

// confirmTransferOpen sends the 150 reply and checks TLS session reuse, as clients start the handshake only then.
// It returns the data connection to use.
func (c *clientHandler) confirmTransferOpen(conn net.Conn) (net.Conn, error) {
	c.writeMessage(StatusFileStatusOK, "Using transfer connection")

	tlsConn, isTLS := conn.(*tls.Conn)
	if !isTLS || c.server.settings.TLSSessionReuse != TLSSessionReuseRequired {
		return conn, nil
	}

	timeout := time.Duration(c.server.settings.ConnectionTimeout) * time.Second

	ctx, cancel := context.WithTimeout(c.closeCtx, timeout)
	defer cancel()

	conn, err := c.handshakeTransfer(ctx, tlsConn)
	if err == nil {
		return conn, nil
	}

	c.discardTransfer()

	if c.closeCtx.Err() != nil {
		// The client is being disconnected: as for an aborted transfer, no reply is sent
		return nil, errTransferCanceled
	}

	c.logger.Warn("TLS session of the data connection not reused", "err", err)
	c.writeMessage(StatusTLSNegotiationFailed, errTLSSessionNotReused.Error())

	return nil, newNetworkError("Unable to open transfer", err)
}

// handshakeTransfer completes the data connection's TLS handshake, moving on to the next passive connection on failure
func (c *clientHandler) handshakeTransfer(ctx context.Context, conn *tls.Conn) (net.Conn, error) {
	for {
		err := conn.HandshakeContext(ctx)
		if err == nil {
			return conn, nil
		}

		err = fmt.Errorf("TLS handshake of the data connection failed: %w", err)

		passive, isPassive := c.transfer.(*passiveTransferHandler)
		if !isPassive || ctx.Err() != nil {
			return nil, err
		}

		c.logger.Warn("Passive data connection refused", "err", err, "remoteAddr", conn.RemoteAddr().String())

		next, errAccept := passive.acceptNext(ctx)
		if errAccept != nil {
			return nil, errors.Join(err, errAccept)
		}

		var isTLS bool
		if conn, isTLS = next.(*tls.Conn); !isTLS {
			return nil, err
		}
	}
}
