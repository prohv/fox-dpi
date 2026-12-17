//go:build !windows

package owner

import (
	"bufio"
	"context"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// lsof exposes connected sockets only when both endpoints are visible.
func snapshot(ctx context.Context) table {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-iUDP", "-FpcPn")
	r, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	at := time.Now()
	if cmd.Start() != nil {
		return nil
	}
	out := table{}
	limited := &io.LimitedReader{R: r, N: 4 << 20}
	scan := bufio.NewScanner(limited)
	var pid int
	var name string
	var proto uint8
	for scan.Scan() {
		s := scan.Text()
		if len(s) < 2 {
			continue
		}
		switch s[0] {
		case 'p':
			pid, _ = strconv.Atoi(s[1:])
			name = ""
			proto = 0
		case 'c':
			name = s[1:]
		case 'P':
			proto = 0
			if s[1:] == "TCP" {
				proto = 6
			} else if s[1:] == "UDP" {
				proto = 17
			}
		case 'n':
			a, b, ok := strings.Cut(s[1:], "->")
			if !ok || proto == 0 {
				continue
			}
			local, _ := netip.ParseAddrPort(a)
			peer, _ := netip.ParseAddrPort(b)
			out.add(local, peer, proto, pid, name, at)
		}
	}
	if limited.N == 0 || scan.Err() != nil {
		cancel()
		out = nil
	}
	if cmd.Wait() != nil {
		return nil
	}
	return out
}
