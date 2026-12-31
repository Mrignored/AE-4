//go:build linux

// The listening end of the TCP carrier. A connection takes over the carrier only after its
// first record authenticates, so a scanner that connects to the port changes nothing.
package main

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"time"
)

// Long enough for a peer on an older build, whose first record may be its first keepalive.
const tcpAdmitTimeout = 45 * time.Second

func tcpAcceptLoop(ln net.Listener, t *Tunnel, c *tcpCarrier) {
	slots := make(chan struct{}, 256) // unauthenticated connections held at once
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("tcp accept failed: %v", err)
			time.Sleep(time.Second)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			wsTuneConn(conn)
			if !tcpAdmit(t, conn) {
				conn.Close()
				return
			}
			c.set(conn)
			log.Printf("tcp accepted: %s", conn.RemoteAddr())
		}()
	}
}

// tcpAdmit reads up to the first data record and reports whether it opens under our key.
// It reads exactly record by record, so the carrier's reader continues where this stops.
func tcpAdmit(t *Tunnel, conn net.Conn) bool {
	conn.SetDeadline(time.Now().Add(tcpAdmitTimeout))
	answered := false
	for i := 0; i < 8; i++ {
		var hdr [tlsRecordHeaderLen]byte
		h := hdr[:2]
		if t.tlsShape {
			h = hdr[:]
		}
		if _, err := io.ReadFull(conn, h); err != nil {
			return false
		}
		n := int(binary.BigEndian.Uint16(h[len(h)-2:]))
		if t.tlsShape && n > tlsRecordReadCeiling {
			return false
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(conn, body); err != nil {
			return false
		}
		if t.tlsShape && hdr[0] != tlsRecAppData {
			// Answer a ClientHello with ServerHello + ChangeCipherSpec, as a TLS server would.
			if hdr[0] == tlsRecHandshake && !answered {
				answered = true
				if _, err := conn.Write(buildTLSServerFlight(body)); err != nil {
					return false
				}
			}
			continue
		}
		if !t.authentic(newOpener(), body) {
			return false
		}
		conn.SetDeadline(time.Time{})
		return true
	}
	return false
}
