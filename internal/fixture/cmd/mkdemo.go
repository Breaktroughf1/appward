// Command mkdemo writes the deliberately vulnerable demo app used in the README.
package main

import (
	"os"
	"path/filepath"

	"github.com/Breaktroughf1/appward/internal/fixture"
)

func main() {
	dir := os.Args[1]
	if _, err := fixture.WriteWebApp(filepath.Join(dir, "web")); err != nil {
		panic(err)
	}
	apk, _, err := fixture.APK()
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.apk"), apk, 0o644); err != nil { //nolint:gosec // developer tool; dir is the maintainer's own argument
		panic(err)
	}
}
