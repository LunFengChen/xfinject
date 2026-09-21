package spawn

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/LunFengChen/xfinject/internal/hide"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/mem"
	"github.com/LunFengChen/xfinject/internal/procfs"
	"github.com/LunFengChen/xfinject/internal/shellcode"
)

func waitAcceptedChild(trap *installedTrap, pkgName, processName string, targetUID int, waitTimeout time.Duration) (acceptedChild, error) {
	zygotePid := trap.zygotePid
	trapAddr := trap.trapAddr
	trapPatchSize := trap.trapPatchSize
	trapOrigBackup := trap.trapOrigBackup
	trapPatch := trap.trapPatch
	prevChildren := trap.prevChildren
	zygoteBase, err := procfs.GetModuleBase(zygotePid, "libandroid_runtime.so")
	if err != nil {
		return acceptedChild{}, fmt.Errorf("zygote libandroid_runtime base: %w", err)
	}

	// Self-identifying scan: poll all new zygote children, look in each for the
	// stub-created RW anonymous mailbox whose pid slot matches the candidate's
	// pid and status >= 1. Only stage_dlopen publishes pid/status, so the match
	// is unambiguous — no cmdline guessing, no racy ordering with unrelated
	// background services that fork from zygote concurrently.
	if waitTimeout <= 0 {
		waitTimeout = DetectTimeout
	}
	detectDeadline := time.Now().Add(waitTimeout)
	logx.L.Info("waiting for stage",
		"package", pkgName,
		"zygote_pid", zygotePid,
		"mailbox_off", uint64(shellcode.DLOPEN_STAGE_MAILBOX_OFF),
		"timeout_ms", waitTimeout.Milliseconds(),
	)
	var childPid int
	var childMailboxAddr uint64
	var childStageCodeAddr uint64
	loggedCandidates := make(map[int]bool)
stageDetectLoop:
	for time.Now().Before(detectDeadline) {
		for pid := range procfs.ChildrenOf(zygotePid) {
			if prevChildren[pid] || !procfs.IsProcessAlive(pid) {
				continue
			}
			ranges, err := procfs.ParseMaps(pid)
			if err != nil {
				if !loggedCandidates[pid] {
					logx.L.Debug("stage candidate maps unavailable", "pid", pid, "error", err)
					loggedCandidates[pid] = true
				}
				continue
			}
			// First pass: locate libandroid_runtime.so base. This MUST be a
			// separate pass from mailbox scanning below: ASLR places the stage
			// bookkeeping VMAs either below or above libandroid_runtime.so, and
			// the maps are address-sorted. Discovering childBase inline meant
			// that whenever the stage mapping sorted first (lower address), the
			// match was gated on a childBase that was still 0, so the spinning
			// child was skipped — detection then succeeded or timed out at
			// random depending on the per-boot ASLR layout.
			var childBase uint64
			for _, r := range ranges {
				if r.Path != "" && strings.Contains(r.Path, "libandroid_runtime.so") {
					childBase = r.Start
					break
				}
			}
			if !loggedCandidates[pid] {
				rwxAnon := 0
				xfiStatus := ""
				for _, r := range ranges {
					if r.Perms == "rwxp" && procfs.IsAnonymousMapPath(r.Path) {
						rwxAnon++
					}
					if procfs.IsAnonymousMapPath(r.Path) && strings.HasPrefix(r.Perms, "rw") && r.End-r.Start >= shellcode.DLOPEN_STAGE_MAILBOX_SIZE {
						if val, err := mem.ReadMem(pid, r.Start, shellcode.DLOPEN_STAGE_MAILBOX_SIZE); err == nil && len(val) == shellcode.DLOPEN_STAGE_MAILBOX_SIZE {
							pidField := binary.LittleEndian.Uint64(val[shellcode.PidSlot : shellcode.PidSlot+8])
							status := binary.LittleEndian.Uint64(val[shellcode.StatusSlot : shellcode.StatusSlot+8])
							stageCode := binary.LittleEndian.Uint64(val[shellcode.CodeSlot : shellcode.CodeSlot+8])
							magic := binary.LittleEndian.Uint64(val[shellcode.MagicSlot : shellcode.MagicSlot+8])
							if int(pidField) == pid && status >= 1 && status <= 4 &&
								magic == shellcode.MailboxMagic &&
								stageCodeMappedFromPath(ranges, stageCode) {
								xfiStatus = fmt.Sprintf("base=0x%x pid=%d status=%d stage_code=0x%x", r.Start, pidField, status, stageCode)
							}
						}
					}
				}
				trapState := "unknown"
				trapHead := ""
				if childBase != 0 {
					childTrapAddr := childBase + (trapAddr - zygoteBase)
					if b, err := mem.ReadMem(pid, childTrapAddr, min(16, len(trapPatch))); err == nil {
						trapHead = fmt.Sprintf("%x", b)
						switch {
						case len(b) <= len(trapPatch) && bytes.Equal(b, trapPatch[:len(b)]):
							trapState = "installed"
						case len(b) <= len(trapOrigBackup) && bytes.Equal(b, trapOrigBackup[:len(b)]):
							trapState = "original"
						default:
							trapState = "other"
						}
					}
				}
				cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				cmdlineText := strings.ReplaceAll(string(cmdline), "\x00", " ")
				statusUID := ""
				if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
					for _, line := range strings.Split(string(status), "\n") {
						if strings.HasPrefix(line, "Uid:") {
							statusUID = strings.TrimSpace(line)
							break
						}
					}
				}
				logx.L.Debug("stage candidate observed",
					"pid", pid,
					"cmdline", strings.TrimSpace(cmdlineText),
					"status_uid", statusUID,
					"maps", len(ranges),
					"child_base", childBase,
					"rwx_anon", rwxAnon,
					"xfi_status", xfiStatus,
					"trap_state", trapState,
					"trap_head", trapHead,
				)
				loggedCandidates[pid] = true
			}
			if childBase == 0 {
				continue
			}
			// Second pass: find the stage mailbox and match the pid + status that
			// stage_dlopen wrote. The stub stores the RX stage mapping base in the
			// debug slot before branching so we can hide that executable VMA too.
			var candidateMailbox uint64
			var candidateStageCode uint64
			var candidateSetArgV0 uint64
			for _, r := range ranges {
				if !procfs.IsAnonymousMapPath(r.Path) || !strings.HasPrefix(r.Perms, "rw") || r.End-r.Start < shellcode.DLOPEN_STAGE_MAILBOX_OFF+shellcode.DLOPEN_STAGE_MAILBOX_SIZE {
					continue
				}
				mb := r.Start + shellcode.DLOPEN_STAGE_MAILBOX_OFF
				val, err := mem.ReadMem(pid, mb, shellcode.DLOPEN_STAGE_MAILBOX_SIZE)
				if err != nil || len(val) != shellcode.DLOPEN_STAGE_MAILBOX_SIZE {
					continue
				}
				pidField := int(binary.LittleEndian.Uint64(val[shellcode.PidSlot : shellcode.PidSlot+8]))
				status := binary.LittleEndian.Uint64(val[shellcode.StatusSlot : shellcode.StatusSlot+8])
				stageCode := binary.LittleEndian.Uint64(val[shellcode.CodeSlot : shellcode.CodeSlot+8])
				magic := binary.LittleEndian.Uint64(val[shellcode.MagicSlot : shellcode.MagicSlot+8])
				if pidField == pid &&
					status >= shellcode.StatusReady &&
					status < shellcode.StatusDone &&
					magic == shellcode.MailboxMagic &&
					stageCodeMappedFromPath(ranges, stageCode) {
					candidateMailbox = mb
					candidateStageCode = stageCode
					candidateSetArgV0 = childBase + (trapAddr - zygoteBase)
					break
				}
			}
			if candidateMailbox == 0 {
				continue
			}

			logx.L.Info("stage ready",
				"child_pid", pid,
				"mailbox", candidateMailbox,
				"value", uint64(shellcode.StatusReady),
			)

			// Revert the trap in this child's setArgV0 page so the stage's BLR
			// lands on real code instead of looping back into our stub. Zygote
			// itself stays trapped until an accepted process loads the payload.
			if err := mem.WriteMem(pid, candidateSetArgV0, trapOrigBackup); err != nil {
				return acceptedChild{pid: pid}, fmt.Errorf("restore child trap: %w", err)
			}
			mem.DiscardTrapPageBestEffort(pid, candidateSetArgV0, trapPatchSize, "restore child trap")
			logx.L.Debug("child trap restored",
				"child_pid", pid,
				"addr", candidateSetArgV0,
				"size", len(trapOrigBackup),
			)

			// Release the single real setArgV0 call.  The stage will then publish
			// status=2 before any payload dlopen.  At that point the child has
			// crossed Android app specialization and carries the target app UID.
			// Keep argv0 as evidence only: on some protected/large apps the final
			// /proc/<pid>/cmdline is not visible until this native stack returns,
			// so blocking here for the final string can deadlock startup and cause
			// ActivityManager's "failed to attach" kill.
			if err := mem.WriteMem(pid, candidateMailbox+shellcode.GateSlot, uint64Bytes(shellcode.GateRestore)); err != nil {
				return acceptedChild{pid: pid}, fmt.Errorf("signal stage restore: %w", err)
			}
			logx.L.Debug("stage restore signaled", "child_pid", pid, "mailbox", candidateMailbox, "slot", uint64(shellcode.GateSlot), "value", uint64(shellcode.GateRestore))

			for time.Now().Before(detectDeadline) {
				if !procfs.IsProcessAlive(pid) {
					logx.L.Info("stage child exited before process-ready decision", "child_pid", pid)
					continue stageDetectLoop
				}
				val, err := mem.ReadMem(pid, candidateMailbox+shellcode.StatusSlot, 8)
				if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= shellcode.StatusDone {
					logx.L.Debug("stage child already done before decision", "child_pid", pid)
					continue stageDetectLoop
				}
				if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= shellcode.StatusProcessNamed {
					var argv0 string
					var argvErr error
					var procUID int
					var uidOK bool
					for {
						argv0, argvErr = procfs.CmdlineArgv0(pid)
						procUID, uidOK = procfs.StatusUID(pid)
						if time.Now().After(detectDeadline) || !procfs.IsProcessAlive(pid) {
							break
						}
						if uidOK && targetUID > 0 && procUID != targetUID {
							// Wrong Linux app id: this is not our package.  Release it
							// immediately so unrelated forks do not stall behind our trap.
							break
						}
						if uidOK && targetUID > 0 && procUID == targetUID {
							break
						}
						logx.L.Debug("stage child waiting for target uid",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"uid_ok", uidOK,
							"target_uid", targetUID,
						)
						time.Sleep(PollInterval)
					}
					decision, reason := ClassifyChild(pkgName, processName, argv0, argvErr == nil, procUID, uidOK, targetUID)
					if decision == ChildWait {
						logx.L.Debug("stage child waiting for selector",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"uid_ok", uidOK,
							"target_uid", targetUID,
							"wanted", WantedProcessName(pkgName, processName),
							"reason", reason,
						)
						time.Sleep(PollInterval)
						continue
					}
					if decision == ChildReject {
						if !procfs.IsProcessAlive(pid) {
							logx.L.Debug("stage child exited before reject",
								"child_pid", pid, "argv0", argv0, "reason", reason)
							continue stageDetectLoop
						}
						if err := mem.WriteMem(pid, candidateMailbox+shellcode.GateSlot, uint64Bytes(shellcode.GateReject)); err != nil {
							if !procfs.IsProcessAlive(pid) {
								logx.L.Debug("stage child exited before reject gate write",
									"child_pid", pid, "argv0", argv0, "reason", reason, "error", err)
								continue stageDetectLoop
							}
							return acceptedChild{pid: pid}, fmt.Errorf("reject stage child: %w", err)
						}
						logx.L.Debug("stage child rejected",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"uid_ok", uidOK,
							"target_uid", targetUID,
							"wanted", WantedProcessName(pkgName, processName),
							"reason", reason,
						)
						continue stageDetectLoop
					}
					if reason == "uid-fallback" {
						logx.L.Debug("stage child uid matched while argv0 is not settled; accepting by uid",
							"child_pid", pid,
							"argv0", argv0,
							"argv_err", argvErr,
							"uid", procUID,
							"target_uid", targetUID,
						)
					}
					if err := mem.WriteMem(pid, candidateMailbox+shellcode.GateSlot, uint64Bytes(shellcode.GateAccept)); err != nil {
						return acceptedChild{pid: pid}, fmt.Errorf("accept stage child: %w", err)
					}
					childPid = pid
					childMailboxAddr = candidateMailbox
					childStageCodeAddr = candidateStageCode
					if err := hide.RegisterSession(childPid, targetUID, pkgName); err != nil {
						logx.L.Warn("vma_hide session register failed (non-fatal)", "child_pid", childPid, "uid", targetUID, "error", err)
					} else if hide.Usable() {
						logx.L.Info("vma_hide session registered", "child_pid", childPid, "uid", targetUID, "package", pkgName)
					}
					logx.L.Info("stage child accepted",
						"child_pid", childPid,
						"mailbox", childMailboxAddr,
						"uid", procUID,
						"argv0", argv0,
						"wanted", WantedProcessName(pkgName, processName),
						"reason", reason,
					)
					break stageDetectLoop
				}
				time.Sleep(PollInterval)
			}
		}
		time.Sleep(PollInterval)
	}
	if childPid == 0 {
		return acceptedChild{}, fmt.Errorf("stage mailbox timeout (no matching %s child appeared)", WantedProcessName(pkgName, processName))
	}
	return acceptedChild{pid: childPid, mailbox: childMailboxAddr, stageCode: childStageCodeAddr}, nil

}
