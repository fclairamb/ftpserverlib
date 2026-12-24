package ftpserver

import (
	"crypto/tls"
	"fmt"
)

// Handle the "USER" command
func (c *clientHandler) handleUSER(user string) error {
	// A new USER ends the current login (RFC 959, 4.1.1): nothing runs with the
	// previous user's driver until a new login succeeds, and nothing the previous
	// user set up (restart offset, pending rename, current directory) carries over.
	// This comes first so that the driver hooks below (PreAuthUser, VerifyConnection,
	// then AuthUser on PASS) see a clean session, and a start directory they set wins.
	// Without a previous login, the path is kept: the driver can set it in ClientConnected.
	if c.driver != nil {
		c.SetPath("/")
	}

	c.driver = nil
	c.ctxRest = 0
	c.ctxRnfr = ""

	if verifier, ok := c.server.driver.(MainDriverExtensionUserVerifier); ok {
		err := verifier.PreAuthUser(c, user)
		if err != nil {
			c.writeMessage(StatusNotLoggedIn, fmt.Sprintf("User rejected: %v", err))
			_ = c.disconnect()

			return nil
		}
	}

	if c.isTLSRequired() && !c.HasTLSForControl() {
		c.writeMessage(StatusServiceNotAvailable, "TLS is required")
		_ = c.disconnect()

		return nil
	}

	if c.HasTLSForControl() {
		if c.handleUserTLS(user) {
			return nil
		}
	}

	c.user = user
	c.userAccepted = true
	c.writeMessage(StatusUserOK, "OK")

	return nil
}

func (c *clientHandler) handleUserTLS(user string) bool {
	verifier, interfaceFound := c.server.driver.(MainDriverExtensionTLSVerifier)

	if !interfaceFound {
		return false
	}

	tlsConn, interfaceFound := c.conn.(*tls.Conn)

	if !interfaceFound {
		return false
	}

	driver, err := verifier.VerifyConnection(c, user, tlsConn)
	if err != nil {
		c.writeMessage(StatusNotLoggedIn, fmt.Sprintf("TLS verification failed: %v", err))
		_ = c.disconnect()

		return true
	}

	if driver != nil {
		c.user = user
		c.userAccepted = true
		c.driver = driver
		c.writeMessage(StatusUserLoggedIn, "TLS certificate ok, continue")

		return true
	}

	return false
}

// Handle the "PASS" command
func (c *clientHandler) handlePASS(param string) error {
	var msg string

	// The TLS requirement is also checked here, so that a PASS sent without
	// a USER can't log a client in over a clear-text connection.
	if c.isTLSRequired() && !c.HasTLSForControl() {
		c.writeMessage(StatusServiceNotAvailable, "TLS is required")
		_ = c.disconnect()

		return nil
	}

	if !c.userAccepted {
		c.writeMessage(StatusBadCommandSequence, "Login with USER first")

		return nil
	}

	c.userAccepted = false

	// The driver is kept only on success: whatever AuthUser returns along with
	// an error is dropped, and a failed re-login doesn't keep the previous driver.
	driver, err := c.server.driver.AuthUser(c, c.user, param)
	if err == nil && driver != nil {
		c.driver = driver
	} else {
		c.driver = nil
	}

	dpa, ok := c.server.driver.(MainDriverExtensionPostAuthMessage)
	if ok {
		msg = dpa.PostAuthMessage(c, c.user, err)
	}

	switch {
	case err == nil && c.driver == nil:
		c.writeMessage(StatusNotLoggedIn, "Unexpected exception (driver is nil)")
		_ = c.disconnect()
	case err != nil:
		if msg == "" {
			msg = fmt.Sprintf("Authentication error: %v", err)
		}

		c.writeMessage(StatusNotLoggedIn, msg)
		_ = c.disconnect()
	default: // err == nil && c.driver != nil
		if msg == "" {
			msg = "Password ok, continue"
		}

		c.writeMessage(StatusUserLoggedIn, msg)
	}

	return nil
}
