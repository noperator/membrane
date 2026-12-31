package membrane

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httputil"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

type publication struct {
	host netip.AddrPort
	port uint16
}

func (p *publication) UnmarshalText(data []byte) error {
	mapping := string(data)
	i := strings.LastIndexByte(mapping, ':')
	if i < 0 {
		return fmt.Errorf("invalid publish mapping %q: expected [host_address:]host_port:agent_port", mapping)
	}
	host := mapping[:i]
	if !strings.Contains(host, ":") {
		host = "127.0.0.1:" + host
	}
	addr, err := netip.ParseAddrPort(host)
	if err != nil || addr.Port() == 0 || addr.Addr().Is4In6() {
		return fmt.Errorf("invalid publish address or host port in %q", mapping)
	}
	port, err := strconv.ParseUint(mapping[i+1:], 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("invalid agent port in %q", mapping)
	}
	p.host, p.port = addr, uint16(port)
	return nil
}

// Bind on the CLI host, including when Docker runs inside Colima. Acquire
// every listener before accepting connections or starting the workload.
func publishPorts(ctx context.Context, s sessionNames, mappings []publication) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	var listeners []*net.TCPListener
	var workers sync.WaitGroup
	closeAll := func() {
		cancel()
		for _, listener := range listeners {
			listener.Close()
		}
		workers.Wait()
	}
	for _, mapping := range mappings {
		network := "tcp4"
		if mapping.host.Addr().Is6() {
			network = "tcp6"
		}
		listener, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(mapping.host))
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("publish %s: %w", mapping.host, err)
		}
		listeners = append(listeners, listener)
	}
	// Each active stream consumes a Docker CLI and a handler process.
	// Bound the number a remote client can start, even on a public bind.
	slots := make(chan struct{}, 64)
	for i, listener := range listeners {
		workers.Add(1)
		go func() {
			defer workers.Done()
			var target string
			for {
				client, err := listener.AcceptTCP()
				if err != nil {
					return
				}
				// Docker assigns the IP at start. Once assigned it stays fixed
				// for this session. Never resolve a name supplied by a client.
				if target == "" {
					out, err := exec.CommandContext(ctx, "docker", "inspect", "-f",
						fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", s.internalNetwork),
						s.agentContainer).Output()
					ip, parseErr := netip.ParseAddr(strings.TrimSpace(string(out)))
					if err != nil || parseErr != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
						client.Close()
						continue
					}
					target = netip.AddrPortFrom(ip, mappings[i].port).String()
				}
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					client.Close()
					return
				}
				workers.Add(1)
				go func() {
					defer workers.Done()
					defer func() { <-slots }()
					defer client.Close()
					cmd := exec.CommandContext(ctx, "docker", "exec", "-i", s.handlerContainer,
						"/usr/local/bin/membrane-forward", target)
					cmd.Stdin = client
					out, err := cmd.StdoutPipe()
					if err != nil || cmd.Start() != nil {
						return
					}
					// Unblock both the stdin copy and writes to idle clients on teardown.
					stop := context.AfterFunc(ctx, func() { client.Close() })
					defer stop()
					if _, err := io.Copy(client, httputil.NewChunkedReader(out)); err != nil || client.CloseWrite() != nil {
						client.Close()
						_ = cmd.Process.Kill()
					}
					_ = cmd.Wait()
				}()
			}
		}()
	}
	return closeAll, nil
}
