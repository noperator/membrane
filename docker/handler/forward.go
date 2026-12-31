// One trusted handler process per inbound connection. Docker exec carries
// the byte stream over stdin/stdout, so the handler opens no listening port.
package main

import (
	"io"
	"net"
	"net/http/httputil"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}
	if os.Args[1] == "--check" {
		return
	}
	conn, err := net.DialTimeout("tcp4", os.Args[1], 10*time.Second)
	if err != nil {
		os.Exit(1)
	}
	defer conn.Close()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		if _, err := io.Copy(conn, os.Stdin); err != nil || conn.(*net.TCPConn).CloseWrite() != nil {
			conn.Close()
		}
	}()
	// Docker keeps stdout open until exec exits. A final chunk lets the
	// host send FIN while the service is still reading from the client.
	out := httputil.NewChunkedWriter(os.Stdout)
	if _, err := io.Copy(out, conn); err != nil || out.Close() != nil {
		return
	}
	<-sent
}
