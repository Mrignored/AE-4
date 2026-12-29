package main

func (t *Tunnel) openInto(o *opener, pkt []byte) ([]byte, bool) {
	p, _, ok := t.openSeq(o, pkt)
	return p, ok
}
