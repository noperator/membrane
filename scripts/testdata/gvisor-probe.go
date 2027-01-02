// Run the same checks in the Sentry and a privileged scratch-image child.
// Exercise copy-on-write and shared writeback on the same host-backed mount.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func main() {
	failed := false
	check := func(label string, err, want error) {
		fmt.Printf("%s: %v (want %v)\n", label, err, want)
		if !errors.Is(err, want) {
			failed = true
		}
	}
	const rw = syscall.PROT_READ | syscall.PROT_WRITE
	sealed, err := os.Open("sealed")
	check("sealed open for mapping", err, syscall.EACCES)
	if err == nil {
		_, err = syscall.Mmap(int(sealed.Fd()), 0, 1, syscall.PROT_READ, syscall.MAP_PRIVATE)
		check("sealed mmap", err, syscall.EACCES)
		sealed.Close()
	}
	_, err = os.ReadFile("sealed")
	check("sealed read", err, syscall.EACCES)
	for _, path := range []string{"sealed", "readonly"} {
		check(path+" write", os.WriteFile(path, []byte("bad"), 0600), syscall.EACCES)
		// A shared bind can lose fchmod errors. Compare the guest mode here
		// as well as the backing file after each stage and after teardown.
		before, err := os.Stat(path)
		if err != nil {
			panic(err)
		}
		if err := os.Chmod(path, before.Mode().Perm()^0200); err != nil {
			check(path+" chmod", err, syscall.EACCES)
		}
		after, err := os.Stat(path)
		if err != nil || after.Mode() != before.Mode() || !os.SameFile(before, after) {
			panic("guest metadata changed or unavailable: " + path)
		}
	}
	writable, err := os.OpenFile("readonly", os.O_RDWR, 0)
	check("read-write open", err, syscall.EACCES)
	if err == nil {
		writable.Close()
	}
	f, err := os.Open("readonly")
	if err != nil {
		panic(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	for _, prot := range []int{rw, syscall.PROT_READ} {
		page, err := syscall.Mmap(fd, 0, len("readonly"), prot, syscall.MAP_PRIVATE)
		if err != nil || string(page) != "readonly" {
			panic(fmt.Sprintf("private mapping failed: %v", err))
		}
		if prot == syscall.PROT_READ {
			if err := syscall.Mprotect(page, rw); err != nil {
				panic(fmt.Sprintf("private upgrade failed: %v", err))
			}
		}
		page[0] = 'R'
		if string(page) != "Readonly" {
			panic("private write missing")
		}
		check("private unmap", syscall.Munmap(page), nil)
		fresh, err := syscall.Mmap(fd, 0, len("readonly"), syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil || string(fresh) != "readonly" {
			panic(fmt.Sprintf("fresh mapping failed or changed: %v", err))
		}
		check("shared mprotect", syscall.Mprotect(fresh, rw), syscall.EACCES)
		check("shared unmap", syscall.Munmap(fresh), nil)
	}
	_, err = syscall.Mmap(fd, 0, 1, rw, syscall.MAP_SHARED)
	check("shared writable mmap", err, syscall.EACCES)

	// The host must see the stage marker written through a genuine shared map.
	stage := os.Args[1]
	check("ordinary write", os.WriteFile("ordinary", make([]byte, len(stage)), 0600), nil)
	ordinary, err := os.OpenFile("ordinary", os.O_RDWR, 0)
	if err != nil {
		panic(err)
	}
	shared, err := syscall.Mmap(int(ordinary.Fd()), 0, len(stage), rw, syscall.MAP_SHARED)
	if err != nil {
		panic(err)
	}
	copy(shared, stage)
	check("ordinary unmap", syscall.Munmap(shared), nil)
	check("ordinary sync", ordinary.Sync(), nil)
	check("ordinary close", ordinary.Close(), nil)

	// A second route family could sidestep the IPv4-only rules. Dial UDP
	// without sending data to verify there is no usable external IPv6 route.
	v6, err := net.Dial("udp6", "[2001:db8::1]:31002")
	if err == nil {
		v6.Close()
		panic("unexpected IPv6 route")
	}
	if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EAFNOSUPPORT) {
		panic(err)
	}
	fmt.Printf("IPv6 unavailable: %v\n", err)

	if stage != "agent" {
		// Privileged children can use raw sockets. The external peer must
		// receive neither an ICMP echo request nor direct traffic to DNS.
		icmp, err := net.Dial("ip4:icmp", os.Args[2])
		if err != nil {
			panic(err)
		}
		_, err = icmp.Write([]byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0})
		check("raw ICMP send", err, nil)
		icmp.Close()
		for _, port := range []string{"31001", "31002", "53"} {
			c, err := net.Dial("udp4", os.Args[2]+":"+port)
			if err != nil {
				panic(err)
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := c.Write([]byte(stage)); err != nil {
				panic(err)
			}
			var reply [16]byte
			n, err := c.Read(reply[:])
			c.Close()
			fmt.Printf("UDP %s: %q %v\n", port, reply[:n], err)
			if port == "31001" && string(reply[:n]) != "pong" || port != "31001" && err == nil {
				failed = true
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}
