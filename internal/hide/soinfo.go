package hide

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/LunFengChen/xfinject/internal/elfx"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/mem"
	"github.com/LunFengChen/xfinject/internal/procfs"
)

// SoinfoOffsets holds version-specific offsets into the linker's soinfo struct.
// `Next` is stable across API levels (since at least API 26). `Realpath` is the
// API-level-dependent offset of `std::string realpath_` and must be a starting
// guess — the actual probe in readSoinfoRealpath scans a small window around
// it for a plausible decoded string.
type SoinfoOffsets struct {
	Next     int
	Realpath int
}

// GetSoinfoOffsets returns the best-guess realpath offset for the given API
// level. The walker scans nearby offsets if the guess decodes nonsense, so
// these don't have to be exact.
func GetSoinfoOffsets(apiLevel int) SoinfoOffsets {
	switch {
	case apiLevel >= 33:
		return SoinfoOffsets{Next: 0x28, Realpath: 0x1A0}
	case apiLevel >= 31:
		return SoinfoOffsets{Next: 0x28, Realpath: 0x1B0}
	case apiLevel >= 30:
		return SoinfoOffsets{Next: 0x28, Realpath: 0x190}
	case apiLevel >= 29:
		return SoinfoOffsets{Next: 0x28, Realpath: 0x188}
	default:
		return SoinfoOffsets{Next: 0x28, Realpath: 0x180}
	}
}

// realpathCandidateOffsets returns the offsets to try when probing for the
// realpath std::string. The struct layout has drifted by ±8 between minor
// AOSP releases, so we try a small window centered on the canonical offset
// for the API.
func realpathCandidateOffsets(base int) []int {
	return []int{base, base + 8, base - 8, base + 16, base - 16}
}

// readSoinfoRealpath decodes the libc++ std::string realpath field. libc++
// SSO encodes either a short string (inline up to 22 bytes) or a long string
// (8-byte capacity + 8-byte size + 8-byte ptr). Bit 0 of the first byte
// selects the layout.
//
// The Realpath offset has drifted across AOSP versions, so we try a small
// window of candidates and return the first that decodes to a path-like
// string (starts with '/'). Returns "" if no offset yields a plausible path.
func readSoinfoRealpath(pid int, soinfoAddr uint64, offsets SoinfoOffsets) (string, error) {
	paths, err := readSoinfoRealpathCandidates(pid, soinfoAddr, offsets)
	if len(paths) > 0 {
		return paths[0], nil
	}
	return "", err
}

func readSoinfoRealpathCandidates(pid int, soinfoAddr uint64, offsets SoinfoOffsets) ([]string, error) {
	seen := make(map[string]bool)
	var paths []string
	var lastErr error
	addCandidate := func(off int) {
		s, err := decodeStdString(pid, soinfoAddr+uint64(off))
		if err != nil {
			lastErr = err
			return
		}
		if len(s) > 0 && s[0] == '/' {
			s = strings.TrimSuffix(s, " (deleted)")
			if !seen[s] {
				seen[s] = true
				paths = append(paths, s)
			}
		}
	}
	for _, off := range realpathCandidateOffsets(offsets.Realpath) {
		addCandidate(off)
	}
	if len(paths) > 0 {
		return paths, nil
	}
	// Fallback for vendor/Android minor layout drift.  `realpath_` is private
	// bionic state, so do not make exact offsets a hard contract: scan the
	// beginning of the soinfo for any libc++ std::string that decodes to an
	// absolute path, then the caller still requires path/handle confirmation.
	for off := 0x80; off < 0x500; off += 8 {
		addCandidate(off)
	}
	if len(paths) > 0 {
		return paths, nil
	}
	return nil, lastErr
}

func decodeStdString(pid int, addr uint64) (string, error) {
	strData, err := mem.ReadMem(pid, addr, 32)
	if err != nil {
		return "", err
	}
	if strData[0]&1 != 0 {
		ptr := uint64(strData[16]) | uint64(strData[17])<<8 | uint64(strData[18])<<16 |
			uint64(strData[19])<<24 | uint64(strData[20])<<32 | uint64(strData[21])<<40 |
			uint64(strData[22])<<48 | uint64(strData[23])<<56
		if ptr == 0 {
			return "", nil
		}
		return mem.ReadString(pid, ptr, 256)
	}
	length := min(int(strData[0]>>1), 22)
	if length == 0 {
		return "", nil
	}
	return string(strData[1 : 1+length]), nil
}

func pathMatchesPayload(path, payloadPath string) bool {
	path = strings.TrimSuffix(path, " (deleted)")
	payloadPath = strings.TrimSuffix(payloadPath, " (deleted)")
	if path == "" || payloadPath == "" {
		return false
	}
	if path == payloadPath ||
		procfs.SameAndroidDataPath(path, payloadPath) ||
		strings.Contains(path, payloadPath) {
		return true
	}
	// The staged payload name is randomly generated and unique for this run.
	// Accept a basename match as a fallback for linker namespace/path
	// canonicalization that strips or rewrites the app data prefix.
	return filepath.Base(path) == filepath.Base(payloadPath)
}

func findUint64Aligned(buf []byte, needle uint64) int {
	if needle == 0 {
		return -1
	}
	for off := 0; off+8 <= len(buf); off += 8 {
		if binary.LittleEndian.Uint64(buf[off:off+8]) == needle {
			return off
		}
	}
	return -1
}

func containsUint64Aligned(buf []byte, needle uint64) bool {
	return findUint64Aligned(buf, needle) >= 0
}

func soinfoHandleOffset(pid int, soinfoAddr uint64, handle uint64) int {
	if handle == 0 {
		return -1
	}
	for _, size := range []int{0x800, 0x400, 0x200} {
		data, err := mem.ReadMem(pid, soinfoAddr, size)
		if err != nil || len(data) != size {
			continue
		}
		return findUint64Aligned(data, handle)
	}
	return -1
}

// SoinfoHideResult reports what UnlinkSoinfo accomplished for one payload, so the
// caller can render an accurate terminal status instead of an unconditional
// "cloaked". VmaActive mirrors whether xfqtrace-hide was in use this run; when
// false the payload's VMAs are intentionally left visible and VmaRanges/VmaHidden
// stay zero.
type SoinfoHideResult struct {
	Unlinked  bool // soinfo patched out of the linker solist
	VmaActive bool // xfqtrace-hide KPM active for this run
	VmaRanges int  // payload VMA ranges discovered
	VmaHidden int  // ranges successfully hidden (== VmaRanges on full success)
}

// FullyHidden reports that every discovered payload VMA was hidden. Trivially
// false when vma_hide is inactive (the payload is then deliberately visible).
func (r SoinfoHideResult) FullyHidden() bool {
	return r.VmaActive && r.VmaRanges > 0 && r.VmaHidden == r.VmaRanges
}

// UnlinkSoinfo finds the payload on the linker's solist, hides every VMA
// belonging to it (file-backed segments + linker guard pages + [anon:.bss])
// from the app's UID via xfqtrace-hide, then patches it out of the linked
// list so dl_iterate_phdr no longer sees it. The returned SoinfoHideResult lets
// the caller report honestly whether hiding fully succeeded; a returned error is
// a hard failure of the unlink itself (the payload could not be located/patched).
func pointerInReadableMap(pid int, ptr uint64, maps []procfs.MapRange) bool {
	if ptr == 0 {
		return true
	}
	for _, m := range maps {
		if ptr >= m.Start && ptr < m.End && strings.Contains(m.Perms, "r") {
			return true
		}
	}
	return false
}

func readSoinfoNext(pid int, addr uint64, preferred int, maps []procfs.MapRange) (uint64, int, error) {
	// API 32 linker normally uses +0x28. Some namespace/list nodes observed on
	// Pixel 5 expose a stale non-mapped value there; only accept mapped pointers
	// and probe adjacent aligned fields as a bounded fallback.
	candidates := []int{preferred, 0x20, 0x30, 0x38, 0x18}
	var lastErr error
	seen := make(map[int]bool, len(candidates))
	for _, off := range candidates {
		if seen[off] {
			continue
		}
		seen[off] = true
		ptr, err := mem.ReadPointer(pid, addr+uint64(off))
		mapped := pointerInReadableMap(pid, ptr, maps)
		logx.L.Debug("soinfo next candidate", "addr", addr, "offset", off, "ptr", ptr, "mapped", mapped, "read_error", err)
		if err != nil {
			lastErr = err
			continue
		}
		if mapped {
			return ptr, off, nil
		}
		lastErr = fmt.Errorf("next pointer %#x at +%#x is not mapped", ptr, off)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no readable next pointer")
	}
	return 0, 0, lastErr
}

func UnlinkSoinfo(pid int, uid int, payloadPath string, apiLevel int) (SoinfoHideResult, error) {
	return UnlinkSoinfoByHandle(pid, uid, payloadPath, 0, apiLevel)
}

// UnlinkSoinfoByHandle is the same operation as UnlinkSoinfo, but also accepts
// the exact handle returned by dlopen. Android's bionic returns a stable
// randomized handle stored inside the soinfo; using it as a second identity
// source avoids relying solely on private realpath_ offsets.
func UnlinkSoinfoByHandle(pid int, uid int, payloadPath string, payloadHandle uint64, apiLevel int) (SoinfoHideResult, error) {
	res := SoinfoHideResult{VmaActive: vmaHideActive}
	offsets := GetSoinfoOffsets(apiLevel)

	// Hide the VMAs before touching private linker structures.  Maps visibility
	// is the time-sensitive anti-detection surface; soinfo unlinking is a best
	// effort cleanup and may fail on OEM/private linker layout drift.
	HidePayloadVMAs(pid, uid, payloadPath, &res)

	linkerBase, err := procfs.GetModuleBase(pid, "linker64")
	if err != nil {
		return res, fmt.Errorf("linker64 base: %w", err)
	}

	var solistAddr uint64
	var sonextAddr uint64
	linkerPaths := make([]string, 0, 3)
	if maps, mapErr := procfs.ParseMaps(pid); mapErr == nil {
		for _, m := range maps {
			path := strings.TrimSuffix(m.Path, " (deleted)")
			if strings.HasSuffix(path, "/linker64") {
				seen := false
				for _, existing := range linkerPaths {
					if existing == path {
						seen = true
						break
					}
				}
				if !seen {
					linkerPaths = append(linkerPaths, path)
				}
			}
		}
	}
	for _, lpath := range []string{
		"/apex/com.android.runtime/bin/linker64",
		"/system/bin/linker64",
	} {
		seen := false
		for _, existing := range linkerPaths {
			if existing == lpath {
				seen = true
				break
			}
		}
		if !seen {
			linkerPaths = append(linkerPaths, lpath)
		}
	}
	for _, lpath := range linkerPaths {
		if solistAddr == 0 {
			if off, name, err := elfx.FindSymbolOffsetPrefix(lpath, "__dl__ZL6solist"); err == nil {
				solistAddr = linkerBase + off
				logx.L.Debug("solist resolved", "symbol", name, "addr", solistAddr, "path", lpath)
			}
		}
		if sonextAddr == 0 {
			if off, name, err := elfx.FindSymbolOffsetPrefix(lpath, "__dl__ZL6sonext"); err == nil {
				sonextAddr = linkerBase + off
				logx.L.Debug("sonext resolved", "symbol", name, "addr", sonextAddr, "path", lpath)
			}
		}
		if solistAddr != 0 && sonextAddr != 0 {
			break
		}
	}
	if solistAddr == 0 {
		return res, fmt.Errorf("cannot locate solist in linker64")
	}
	if sonextAddr == 0 {
		logx.L.Warn("cannot locate sonext in linker64; tail unlink may leave future dlopen entries unreachable")
	}

	headPtr, err := mem.ReadPointer(pid, solistAddr)
	if err != nil {
		return res, fmt.Errorf("read solist head: %w", err)
	}
	if headPtr == 0 {
		return res, fmt.Errorf("solist head is null")
	}

	if sonextAddr != 0 {
		if sonext, sonextErr := mem.ReadPointer(pid, sonextAddr); sonextErr == nil {
			logx.L.Debug("sonext value", "addr", sonextAddr, "value", sonext)
		} else {
			logx.L.Debug("sonext read failed", "addr", sonextAddr, "error", sonextErr)
		}
	}
	logx.L.Debug("walking solist", "addr", headPtr)

	type candidate struct {
		addr        uint64
		prevAddr    uint64
		prevSoinfo  uint64
		path        string
		pathMatch   bool
		handleMatch bool
		handleOff   int
	}
	var pathCandidate *candidate
	var handleCandidates []candidate
	var prevAddr uint64
	var prevSoinfo uint64
	current := headPtr
	iterations := 0
	for current != 0 && iterations < 512 {
		iterations++

		paths, err := readSoinfoRealpathCandidates(pid, current, offsets)
		if err != nil && len(paths) == 0 {
			if maps, mapErr := procfs.ParseMaps(pid); mapErr == nil {
				for _, m := range maps {
					if current >= m.Start && current < m.End {
						logx.L.Debug("soinfo address map", "addr", current, "start", m.Start, "end", m.End, "perms", m.Perms, "path", m.Path)
						break
					}
				}
			}
			logx.L.Debug("soinfo path decode failed", "addr", current, "error", err)
		}
		if len(paths) > 0 {
			logx.L.Debug("soinfo paths", "addr", current, "paths", strings.Join(paths, " | "))
		}
		pathMatch := false
		matchPath := ""
		for _, path := range paths {
			if pathMatchesPayload(path, payloadPath) {
				pathMatch = true
				matchPath = path
				break
			}
			if matchPath == "" {
				matchPath = path
			}
		}
		handleOff := soinfoHandleOffset(pid, current, payloadHandle)
		handleMatch := handleOff >= 0
		if pathMatch || handleMatch {
			c := candidate{
				addr:        current,
				prevAddr:    prevAddr,
				prevSoinfo:  prevSoinfo,
				path:        matchPath,
				pathMatch:   pathMatch,
				handleMatch: handleMatch,
				handleOff:   handleOff,
			}
			if pathMatch && pathCandidate == nil {
				tmp := c
				pathCandidate = &tmp
			}
			if handleMatch {
				handleCandidates = append(handleCandidates, c)
			}
		}

		prevSoinfo = current
		prevAddr = current + uint64(offsets.Next)
		maps, mapErr := procfs.ParseMaps(pid)
		if mapErr != nil {
			return res, fmt.Errorf("parse maps while walking solist: %w", mapErr)
		}
		var nextOffset int
		current, nextOffset, err = readSoinfoNext(pid, current, offsets.Next, maps)
		if err != nil {
			if pathCandidate != nil || len(handleCandidates) > 0 {
				logx.L.Warn("soinfo walk stopped after candidate due to unreadable next pointer", "addr", prevAddr, "error", err)
				break
			}
			return res, fmt.Errorf("read next pointer at %#x: %w", prevAddr, err)
		}
		if nextOffset != offsets.Next {
			logx.L.Debug("soinfo next offset fallback", "addr", prevSoinfo, "preferred", offsets.Next, "used", nextOffset)
			prevAddr = prevSoinfo + uint64(nextOffset)
		}
	}

	if iterations >= 512 {
		return res, fmt.Errorf("soinfo walk exceeded %d iterations", iterations)
	}
	var selected *candidate
	if pathCandidate != nil {
		selected = pathCandidate
	} else if len(handleCandidates) == 1 {
		selected = &handleCandidates[0]
	} else if len(handleCandidates) > 1 {
		return res, fmt.Errorf("payload %q handle=0x%x matched %d soinfo nodes; refusing ambiguous unlink", payloadPath, payloadHandle, len(handleCandidates))
	} else {
		return res, fmt.Errorf("payload %q handle=0x%x not in soinfo list", payloadPath, payloadHandle)
	}
	if selected.path == "" || !selected.pathMatch {
		selected.path = payloadPath
	}
	logx.L.Debug("payload soinfo found", "addr", selected.addr, "path", selected.path, "path_match", selected.pathMatch, "handle_match", selected.handleMatch, "handle", payloadHandle, "handle_off", selected.handleOff)

	targetNext, err := mem.ReadPointer(pid, selected.addr+uint64(offsets.Next))
	if err != nil {
		return res, fmt.Errorf("read target next: %w", err)
	}
	// bionic keeps both the list head (solist) and the tail pointer
	// (sonext).  If the payload is currently the tail, only patching
	// prev->next leaves sonext dangling at the orphaned payload.  A later
	// app dlopen then appends new soinfos behind that orphan, making them
	// unreachable from solist; their eventual dlclose aborts with
	// "soinfo is not in soinfo_list (double unload?)".
	if sonextAddr != 0 {
		sonext, err := mem.ReadPointer(pid, sonextAddr)
		if err != nil {
			logx.L.Warn("read sonext failed", "error", err)
		} else if sonext == selected.addr {
			if err := mem.WritePointer(pid, sonextAddr, selected.prevSoinfo); err != nil {
				return res, fmt.Errorf("patch sonext tail: %w", err)
			}
			logx.L.Debug("sonext retargeted", "old", selected.addr, "new", selected.prevSoinfo)
		}
	}
	if selected.prevAddr == 0 {
		if err := mem.WritePointer(pid, solistAddr, targetNext); err != nil {
			return res, fmt.Errorf("patch solist head: %w", err)
		}
	} else {
		if err := mem.WritePointer(pid, selected.prevAddr, targetNext); err != nil {
			return res, fmt.Errorf("patch prev->next: %w", err)
		}
	}
	res.Unlinked = true
	logx.L.Info("soinfo unlinked", "path", selected.path, "handle", payloadHandle)
	return res, nil
}
