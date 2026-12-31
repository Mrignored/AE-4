// Which local address a carrier speaks from, on a server that has more than one.
package main

import (
	"log"
	"net"
)

// bindIP is the source address "listen" asks for: its host, when that names one specific
// address this machine holds. A wildcard means "let the routing table choose", and so does an
// address that is not ours — a config that carried one before dialers honoured it must keep
// working.
func bindIP(listen string) net.IP {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return ip
		}
	}
	log.Printf("warning: listen address %s is not on this machine; dialling from the default address", host)
	return nil
}

// dialerFrom is a TCP dialer that leaves from the address "listen" names, if it names one.
func dialerFrom(listen string) net.Dialer {
	var d net.Dialer
	if ip := bindIP(listen); ip != nil {
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return d
}
