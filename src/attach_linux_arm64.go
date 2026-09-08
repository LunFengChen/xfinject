//go:build linux && arm64

package xfinject

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ptracePeek        = 0
	ptraceCont        = 7
	ptraceDetach      = 17
	ptraceInterrupt   = 0x4207
	arm64Mmap         = 222
	arm64Mprotect     = 226
	protReadWriteExec = 7
	protReadExec      = 5
	mapPrivateAnon    = 0x22
)

func waitPtrace(pid int) error {
	var status syscall.WaitStatus
	_, err := syscall.Wait4(pid, &status, 0, nil)
	if err != nil {
		return err
	}
	if !status.Stopped() {
		return fmt.Errorf("target %d did not stop: %v", pid, status)
	}
	return nil
}

func arm64Gadget(pid int, needle uint32) (uint64, error) {
	ranges, err := ParseMaps(pid)
	if err != nil {
		return 0, err
	}
	for _, r := range ranges {
		if !strings.Contains(r.Perms, "x") || r.End <= r.Start || r.End-r.Start > 16<<20 {
			continue
		}
		data, err := ReadMem(pid, r.Start, int(r.End-r.Start))
		if err != nil {
			continue
		}
		for off := 0; off+4 <= len(data); off += 4 {
			if binary.LittleEndian.Uint32(data[off:off+4]) == needle {
				return r.Start + uint64(off), nil
			}
		}
	}
	return 0, fmt.Errorf("ARM64 gadget %#x not found in target", needle)
}

func attachRemoteSyscall(pid int, regs *unix.PtraceRegs, svc, brk uint64, nr uint64, args ...uint64) (uint64, error) {
	orig := *regs
	for i := range args {
		if i < 6 {
			regs.Regs[i] = args[i]
		}
	}
	regs.Regs[8] = nr
	regs.Pc = svc
	regs.Regs[30] = brk
	if err := unix.PtraceSetRegs(pid, regs); err != nil {
		return 0, err
	}
	if err := unix.PtraceCont(pid, 0); err != nil {
		return 0, err
	}
	if err := waitPtrace(pid); err != nil {
		return 0, err
	}
	if err := unix.PtraceGetRegs(pid, regs); err != nil {
		return 0, err
	}
	ret := regs.Regs[0]
	*regs = orig
	if ret >= ^uint64(0)-4095 {
		return 0, syscall.Errno(-int64(ret))
	}
	return ret, nil
}

func runAttachInjector(pkgName string, targetPID int, libPaths []string, apiLevel int, waitTimeout time.Duration, autostartSymbol, autostartArg string) (int, error) {
	if len(libPaths) == 0 {
		return 0, fmt.Errorf("at least one payload library is required")
	}
	if !IsProcessAlive(targetPID) {
		return 0, fmt.Errorf("target pid %d is not alive", targetPID)
	}
	if err := unix.PtraceAttach(targetPID); err != nil {
		return 0, fmt.Errorf("ptrace attach %d: %w", targetPID, err)
	}
	attached := true
	defer func() {
		if attached {
			_ = unix.PtraceDetach(targetPID)
		}
	}()
	if err := waitPtrace(targetPID); err != nil {
		return 0, fmt.Errorf("wait for ptrace attach: %w", err)
	}
	var regs unix.PtraceRegs
	if err := unix.PtraceGetRegs(targetPID, &regs); err != nil {
		return 0, fmt.Errorf("get target regs: %w", err)
	}
	svc, err := arm64Gadget(targetPID, 0xd4000001)
	if err != nil {
		return 0, err
	}
	brk, err := arm64Gadget(targetPID, 0xd4200000)
	if err != nil {
		return 0, err
	}
	mailbox, err := attachRemoteSyscall(targetPID, &regs, svc, brk, arm64Mmap, 0, pageSize, protReadWriteExec, mapPrivateAnon, ^uint64(0), 0)
	if err != nil {
		return 0, fmt.Errorf("remote mmap mailbox: %w", err)
	}
	stage, err := attachRemoteSyscall(targetPID, &regs, svc, brk, arm64Mmap, 0, DLOPEN_STAGE_SIZE, protReadWriteExec, mapPrivateAnon, ^uint64(0), 0)
	if err != nil {
		return 0, fmt.Errorf("remote mmap stage: %w", err)
	}
	linkerBase, err := GetModuleBase(targetPID, "linker64")
	if err != nil {
		return 0, err
	}
	linkerPath := "/system/bin/linker64"
	dlopenOff, err := FindSymbolOffset(linkerPath, "__loader_dlopen")
	if err != nil {
		return 0, err
	}
	libcBase, err := GetModuleBase(targetPID, "libc.so")
	if err != nil {
		return 0, err
	}
	getpidOff, err := FindSymbolOffset("/system/lib64/libc.so", "getpid")
	if err != nil {
		return 0, err
	}
	var dlsym uint64
	if autostartSymbol != "" {
		off, e := FindSymbolOffset(linkerPath, "dlsym")
		if e != nil {
			off, e = FindSymbolOffset(linkerPath, "__loader_dlsym")
		}
		if e != nil {
			return 0, e
		}
		dlsym = linkerBase + off
	}
	image, err := BuildDlopenStageImage(linkerBase+dlopenOff, dlsym, libcBase+getpidOff, libPaths, autostartSymbol, autostartArg)
	if err != nil {
		return 0, err
	}
	if err := WriteMem(targetPID, stage, image); err != nil {
		return 0, fmt.Errorf("write attach stage: %w", err)
	}
	if _, err := attachRemoteSyscall(targetPID, &regs, svc, brk, arm64Mprotect, stage, DLOPEN_STAGE_SIZE, protReadExec); err != nil {
		return 0, fmt.Errorf("remote stage mprotect: %w", err)
	}
	if err := WritePointer(targetPID, mailbox+stageGateSlot, stageGateRestore); err != nil {
		return 0, err
	}
	regs.Pc = stage
	regs.Regs[16] = mailbox
	if err := unix.PtraceSetRegs(targetPID, &regs); err != nil {
		return 0, err
	}
	if err := unix.PtraceCont(targetPID, 0); err != nil {
		return 0, err
	}
	deadline := time.Now().Add(waitTimeout)
	if waitTimeout <= 0 {
		deadline = time.Now().Add(detectTimeout)
	}
	for time.Now().Before(deadline) {
		if !IsProcessAlive(targetPID) {
			return 0, fmt.Errorf("target exited during attach")
		}
		v, e := ReadPointer(targetPID, mailbox+stageStatusSlot)
		if e == nil && v >= stageStatusDone {
			break
		}
		time.Sleep(pollInterval)
	}
	if v, _ := ReadPointer(targetPID, mailbox+stageStatusSlot); v < stageStatusDone {
		return 0, fmt.Errorf("attach stage timeout")
	}
	_ = unix.Syscall
	unix.PtraceInterrupt(targetPID)
	_ = waitPtrace(targetPID)
	_ = unix.PtraceDetach(targetPID)
	attached = false
	return targetPID, nil
}
