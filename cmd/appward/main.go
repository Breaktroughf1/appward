// Command appward audits the client-side blast radius of mobile and web apps.
package main

import (
	"os"

	"github.com/Breaktroughf1/appward/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{Stdout: os.Stdout, Stderr: os.Stderr}))
}
