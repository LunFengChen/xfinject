package spawn

import (
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"github.com/LunFengChen/xfinject/internal/hide"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/mem"
	"github.com/LunFengChen/xfinject/internal/procfs"
	"github.com/LunFengChen/xfinject/internal/shellcode"
)

func cloakChild(trap *installedTrap, child acceptedChild, pkgName string, libPaths []string, targetUID, apiLevel int, startedAt time.Time) (int, error) {
	childPid := child.pid
	childMailboxAddr := child.mailbox
	childStageCodeAddr := child.stageCode
	codeOrigBackup := trap.codeOrigBackup
	codePatchSize := trap.codePatchSize
	// Gated load loop. The stage loads libPaths in order; for each payload i it
	// publishes loaded>=i+1 once its dlopen returns (handle in the handle slot,
	// held stable until we ack), then spins for gate>=i+3. We confirm the handle
	// and ack so the stage advances to payload i+1.
	//
	// The soinfo-unlink + VMA-hide teardown is DEFERRED to after every payload is
	// loaded (below). Unlinking a soinfo that happens to be the linker's solist
	// tail leaves the linker's internal tail pointer dangling at the orphaned
	// node, so the NEXT dlopen chains its soinfo onto that node and becomes
	// unreachable from the list head — which silently dropped payload i+1 from
	// the walk. Tearing everything down only once loading is finished keeps the
	// chain intact for every payload and matches the original post-stage timing.
	payloadHandles := make([]uint64, len(libPaths))
	precleaned := make([]bool, len(libPaths))
	soinfoUnlinked := 0
	vmaRangesTotal, vmaHiddenTotal := 0, 0
	for i, libPath := range libPaths {
		var handle uint64
		gotLoaded := false
		dlopenDeadline := time.Now().Add(DlopenTimeout)
		for time.Now().Before(dlopenDeadline) {
			if !procfs.IsProcessAlive(childPid) {
				return childPid, fmt.Errorf("child exited before dlopen of payload %d (%s)", i, libPath)
			}
			val, err := mem.ReadMem(childPid, childMailboxAddr, shellcode.LoadedSlot+8)
			if err == nil && len(val) == shellcode.LoadedSlot+8 &&
				binary.LittleEndian.Uint64(val[shellcode.LoadedSlot:shellcode.LoadedSlot+8]) >= uint64(i+1) {
				handle = binary.LittleEndian.Uint64(val[0:8])
				gotLoaded = true
				break
			}
			time.Sleep(PollInterval)
		}
		if !gotLoaded {
			logx.L.Warn("dlopen wait timed out — payload may not be loaded",
				"index", i, "payload", libPath, "mailbox", childMailboxAddr)
		} else if handle == 0 {
			logx.L.Warn("dlopen returned null — payload not loaded", "index", i, "payload", libPath)
		} else {
			logx.L.Info("dlopen complete", "index", i, "payload", libPath, "handle", handle)
		}
		payloadHandles[i] = handle

		// Keep the child suspended in the stage gate while removing the freshly
		// loaded payload from linker visibility. Releasing the final gate first
		// lets the app resume with a visible foreign VMA/soinfo for one scheduler
		// turn, which is enough for its startup integrity check to kill the process.
		if i == len(libPaths)-1 && handle != 0 {
			hr, cleanupErr := hide.UnlinkSoinfoByHandle(childPid, targetUID, libPath, handle, apiLevel)
			if cleanupErr != nil {
				logx.L.Warn("pre-release payload cleanup failed (non-fatal)", "index", i, "payload", libPath, "error", cleanupErr)
			} else {
				precleaned[i] = true
				if hr.Unlinked {
					soinfoUnlinked++
				}
				vmaRangesTotal += hr.VmaRanges
				vmaHiddenTotal += hr.VmaHidden
				logx.L.Info("pre-release payload cleanup", "index", i, "payload", libPath, "soinfo_unlinked", hr.Unlinked, "vmas_hidden", fmt.Sprintf("%d/%d", hr.VmaHidden, hr.VmaRanges))
			}
		}

		// Ack payload i: gate=i+3 releases the stage to the next payload (or, for
		// the last one, to its final madvise + status=3 + RET).
		if err := mem.WriteMem(childPid, childMailboxAddr+shellcode.GateSlot, uint64Bytes(uint64(i+3))); err != nil {
			return childPid, fmt.Errorf("ack payload %d: %w", i, err)
		}
		logx.L.Debug("payload acked", "index", i, "slot", uint64(shellcode.GateSlot), "value", uint64(i+3))
	}

	// Wait for the stage to finish executing. The stage writes status=3 as its
	// very last action before RET, so once we observe it the stage page is no
	// longer running. Bounded poll instead of a fixed sleep.
	var stageDoneValue uint64
	stageDoneDeadline := time.Now().Add(StageDoneTimeout)
	for time.Now().Before(stageDoneDeadline) {
		val, err := mem.ReadMem(childPid, childMailboxAddr+16, 8)
		if err == nil && len(val) == 8 && binary.LittleEndian.Uint64(val) >= 3 {
			stageDoneValue = binary.LittleEndian.Uint64(val)
			break
		}
		time.Sleep(PollInterval)
	}
	if stageDoneValue >= 3 {
		logx.L.Debug("stage done", "mailbox", childMailboxAddr, "value", stageDoneValue)
	} else {
		logx.L.Warn("stage done signal not observed", "mailbox", childMailboxAddr)
	}
	if childStageCodeAddr != 0 {
		restoreAddr := childStageCodeAddr - shellcode.CAVE_STAGE_OFF
		if err := mem.WriteMem(childPid, restoreAddr, codeOrigBackup); err != nil {
			logx.L.Warn("restore child cave failed (non-fatal)", "child_pid", childPid, "addr", restoreAddr, "error", err)
		} else {
			mem.DiscardTrapPageBestEffort(childPid, restoreAddr, codePatchSize, "restore child cave")
			logx.L.Debug("child cave restored", "child_pid", childPid, "addr", restoreAddr)
		}
	}

	// Per-payload teardown, now that every payload is loaded: unlink each soinfo
	// from the solist and hide its VMA ranges. UnlinkSoinfo walks from the list
	// head and re-links prev->next each time, so the remaining payloads stay
	// reachable regardless of unlink order. Matches by the staged path and by
	// the dlopen-returned handle stored in bionic's soinfo, so private realpath
	// layout drift does not make unlinking brittle.
	for i, libPath := range libPaths {
		if precleaned[i] {
			logx.L.Debug("post-stage payload cleanup skipped: already cleaned before gate release", "index", i, "payload", libPath)
			continue
		}
		logx.L.Debug("hide payload vmas first; delayed soinfo unlink follows", "index", i, "payload", libPath)
		hr := hide.SoinfoHideResult{VmaActive: hide.Usable()}
		hide.HidePayloadVMAs(childPid, targetUID, libPath, &hr)
		vmaRangesTotal += hr.VmaRanges
		vmaHiddenTotal += hr.VmaHidden
		// 延迟 unlink：cave 早期 linker 未稳，等 app 主 so 装载完后再摘链
		// （约 +800ms，赶在 SG 首轮反篡改检查 ~1.9s 之前）。内联 sleep 保证
		// CLI 退出前完成。
		time.Sleep(800 * time.Millisecond)
		if procfs.IsProcessAlive(childPid) {
			hr2, err := hide.UnlinkSoinfoByHandle(childPid, targetUID, libPath, payloadHandles[i], apiLevel)
			if err != nil {
				logx.L.Warn("delayed soinfo unlink failed (non-fatal)", "payload", libPath, "error", err)
			} else {
				if hr2.Unlinked {
					soinfoUnlinked++
				}
				logx.L.Info("delayed soinfo unlink done", "payload", libPath, "unlinked", hr2.Unlinked, "vmas_hidden", fmt.Sprintf("%d/%d", hr2.VmaHidden, hr2.VmaRanges))
			}
		} else {
			logx.L.Debug("delayed unlink skipped: child gone", "pid", childPid)
		}
	}

	// Hide the RW mailbox VMA when vma_hide is active. The stage itself lives
	// in the restored startVm cave, so there is no extra RX mapping.
	stageHidden := false
	if hide.Usable() {
		stageHideNeed, stageHideOK := 1, 0
		mailboxBase := childMailboxAddr - shellcode.DLOPEN_STAGE_MAILBOX_OFF
		mailboxEnd := mailboxBase + shellcode.STAGE_REGION_SIZE
		if err := hide.HideProcessVMA(childPid, targetUID, mailboxBase, mailboxEnd, "stage-mailbox"); err != nil {
			logx.L.Warn("stage mailbox vma_hide failed (non-fatal)", "error", err)
		} else {
			stageHideOK++
			logx.L.Info("stage mailbox vma hidden", "stage_base", mailboxBase, "stage_end", mailboxEnd)
		}
		stageHidden = stageHideOK == stageHideNeed
	}

	// Every payload is dlopen'd by now (the mapping persists independently of the
	// file), so the on-disk sandbox copies are pure forensic residue — remove them.
	// A crash before this point is covered by the failure-path cleanup in main.go.
	for _, p := range libPaths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			logx.L.Debug("staged payload remove failed", "path", p, "error", err)
		}
	}

	// Honest terminal status. "cloaked" is reserved for a run where every required
	// hide step actually succeeded; otherwise we report "loaded" and spell out what
	// is still visible, so a degraded run is never mistaken for full stealth — and
	// --vma-hide=never (which hides nothing by design) is never labelled cloaked.
	allUnlinked := soinfoUnlinked == len(libPaths)
	payloadsHidden := vmaRangesTotal > 0 && vmaHiddenTotal == vmaRangesTotal
	fullyHidden := hide.Usable() && allUnlinked && payloadsHidden && stageHidden
	status := []any{
		"child_pid", childPid,
		"payloads", len(libPaths),
		"uid", targetUID,
		"soinfo_unlinked", fmt.Sprintf("%d/%d", soinfoUnlinked, len(libPaths)),
		"vma_hide", hide.Usable(),
		"payload_vmas", fmt.Sprintf("%d/%d", vmaHiddenTotal, vmaRangesTotal),
		"stage_hidden", stageHidden,
		"elapsed_ms", time.Since(startedAt).Milliseconds(),
	}
	switch {
	case fullyHidden:
		logx.L.Info("cloaked", status...)
	case !hide.Usable():
		logx.L.Info("loaded — vma_hide inactive, payload visible in /proc/maps", status...)
	case hide.Strict():
		// Operator demanded hiding (--vma-hide=always) but it did not fully take.
		logx.L.Error("loaded but NOT fully hidden despite --vma-hide=always", status...)
	default:
		logx.L.Warn("loaded — degraded hiding (partially visible)", status...)
	}
	return childPid, nil

}
