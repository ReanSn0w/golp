package main

import (
	"fmt"
	"os"

	"login-page/internal/loginpage"
)

var version = "dev"

func main() {
	if err := loginpage.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, version); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
