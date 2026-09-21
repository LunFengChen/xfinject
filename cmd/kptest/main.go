package main

import (
	"fmt"
	"os"

	"github.com/LunFengChen/xfinject/internal/kpm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: kptest load <path> [args] | unload <name> | ctl <name> <args> | list | nums | info <name>")
		return
	}
	switch os.Args[1] {
	case "load":
		if len(os.Args) < 3 {
			fmt.Println("need path")
			return
		}
		args := ""
		if len(os.Args) > 3 {
			args = os.Args[3]
		}
		r1, errno := kpm.Load(os.Args[2], args)
		fmt.Printf("kpm load %s: r1=0x%x errno=%v\n", os.Args[2], r1, errno)
	case "unload":
		if len(os.Args) < 3 {
			fmt.Println("need name")
			return
		}
		r1, errno := kpm.Unload(os.Args[2])
		fmt.Printf("kpm unload %s: r1=0x%x errno=%v\n", os.Args[2], r1, errno)
	case "ctl":
		if len(os.Args) < 4 {
			fmt.Println("need name and args")
			return
		}
		out, err := kpm.KpmControl(os.Args[2], os.Args[3])
		fmt.Printf("kpm ctl %s %s: out=%q err=%v\n", os.Args[2], os.Args[3], out, err)
	case "list":
		out, err := kpm.List()
		fmt.Printf("kpm list: out=%q err=%v\n", out, err)
	case "nums":
		r1, errno := kpm.Nums()
		fmt.Printf("kpm nums: r1=0x%x (%d) errno=%v\n", r1, int64(r1), errno)
	case "info":
		if len(os.Args) < 3 {
			fmt.Println("need name")
			return
		}
		info, r1, errno := kpm.Info(os.Args[2])
		fmt.Printf("kpm info %s: r1=0x%x errno=%v info=%q\n", os.Args[2], r1, errno, info)
	default:
		fmt.Println("unknown cmd")
	}
}
