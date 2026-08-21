package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	kpSupercallNR = 45
	kpMajor, kpMinor, kpPatch = 0, 13, 2
	kpMagicTag = 0x1158
	kpHelloMagic = 0x11581158
	kpCmdHello = 0x1000
	kpCmdKpmLoad = 0x1020
	kpCmdKpmControl = 0x1022
	kpCmdKpmUnload = 0x1021
	kpCmdKpmNums = 0x1030
	kpCmdKpmList = 0x1031
	kpCmdKpmInfo = 0x1032
	keyDefault = "xiaofeng777"
)

func verAndCmd(cmd uintptr) uintptr {
	vc := uintptr((kpMajor << 16) | (kpMinor << 8) | kpPatch)
	return (vc << 32) | (kpMagicTag << 16) | (cmd & 0xFFFF)
}

func sc(key string, cmd uintptr, a1, a2, a3 uintptr) (uintptr, syscall.Errno) {
	kp, _ := syscall.BytePtrFromString(key)
	r1, _, errno := syscall.Syscall6(kpSupercallNR, uintptr(unsafe.Pointer(kp)), verAndCmd(cmd), a1, a2, a3, 0)
	return r1, errno
}

func main() {
	key := keyDefault
	if v := os.Getenv("KP_SUPERKEY"); v != "" { key = v }
	if len(os.Args) < 2 { fmt.Println("usage: kptest load <path> [args] | unload <name> | ctl <name> <args> | list | nums | info <name>"); return }
	switch os.Args[1] {
	case "load":
		if len(os.Args) < 3 { fmt.Println("need path"); return }
		path := os.Args[2]
		args := ""
		if len(os.Args) > 3 { args = os.Args[3] }
		pp, _ := syscall.BytePtrFromString(path)
		ap, _ := syscall.BytePtrFromString(args)
		r1, errno := sc(key, kpCmdKpmLoad, uintptr(unsafe.Pointer(pp)), uintptr(unsafe.Pointer(ap)), 0)
		fmt.Printf("kpm load %s: r1=0x%x errno=%v\n", path, r1, errno)
	case "unload":
		np, _ := syscall.BytePtrFromString(os.Args[2])
		r1, errno := sc(key, kpCmdKpmUnload, uintptr(unsafe.Pointer(np)), 0, 0)
		fmt.Printf("kpm unload %s: r1=0x%x errno=%v\n", os.Args[2], r1, errno)
	case "ctl":
		np, _ := syscall.BytePtrFromString(os.Args[2])
		ap, _ := syscall.BytePtrFromString(os.Args[3])
		out := make([]byte, 4096)
		r1, errno := sc(key, kpCmdKpmControl, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(ap)), uintptr(unsafe.Pointer(&out[0])))
		fmt.Printf("kpm ctl %s %s: r1=0x%x errno=%v out=%q\n", os.Args[2], os.Args[3], r1, errno, string(out))
	case "nums":
		r1, errno := sc(key, kpCmdKpmNums, 0, 0, 0)
		fmt.Printf("kpm nums: r1=0x%x (%d) errno=%v\n", r1, int64(r1), errno)
	case "info":
		np, _ := syscall.BytePtrFromString(os.Args[2])
		buf := make([]byte, 4096)
		r1, errno := sc(key, kpCmdKpmInfo, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		fmt.Printf("kpm info %s: r1=0x%x errno=%v info=%q\n", os.Args[2], r1, errno, string(buf))
	default:
		fmt.Println("unknown cmd")
	}
}
