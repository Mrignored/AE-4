//go:build !linux

package main

// configureSpoof is a no-op on non-Linux platforms.
func configureSpoof(cfg *Config, tunIface string) {}

// pickFakeSourceIP returns the real source IP unchanged on non-Linux platforms.
func pickFakeSourceIP(spoof *SpoofConfig, realSrc [4]byte) [4]byte { return realSrc }
