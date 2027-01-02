// A static ELF fixture for execution policy, live nested Docker descendants
// and terminal signals. The same binary runs in an empty inner image.
package main

import (
	"bufio"
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) == 1 {
		return
	}
	if err := os.WriteFile("ready", nil, 0644); err != nil {
		panic(err)
	}
	if os.Args[1] == "tty" {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			panic(err)
		}
		fmt.Print("TTY INPUT ", line)
		// Default SIGINT handling exits with 130 when Ctrl-C reaches us.
		for {
			time.Sleep(time.Second)
		}
	}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat("continue"); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("test barrier timed out")
}
