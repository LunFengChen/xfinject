package main

import (
	"os"

	"github.com/LunFengChen/xfinject"
)

func main() {
	os.Exit(xfinject.RunCLI(os.Args[1:]))
}
