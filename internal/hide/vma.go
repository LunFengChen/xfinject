package hide

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/LunFengChen/xfinject/internal/kpm"
	"github.com/LunFengChen/xfinject/internal/logx"
	"github.com/LunFengChen/xfinject/internal/procfs"
)

type payloadVmaRange struct {
	Start uint64
	End   uint64
	Perms string
	Path  string
}

// findPayloadVmaRanges returns every VMA belonging to the loaded payload:
// the three file-backed PT_LOAD segments and the linker's adjacent satellite
// mappings (PROT_NONE guards from the initial reservation, and the
// [anon:.bss] tail of the last LOAD whose memsz > filesz). All of these are
// dead giveaways of which library was loaded; we hide them together.
func findPayloadVmaRanges(pid int, payloadPath string) ([]payloadVmaRange, error) {
	ranges, err := procfs.ParseMaps(pid)
	if err != nil {
		return nil, fmt.Errorf("parse maps: %w", err)
	}
	var result []payloadVmaRange
	for _, r := range ranges {
		if r.Path != "" && pathMatchesPayload(r.Path, payloadPath) {
			result = append(result, payloadVmaRange{Start: r.Start, End: r.End, Perms: r.Perms, Path: r.Path})
			logx.L.Debug("payload segment", "start", r.Start, "end", r.End, "perms", r.Perms)
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("payload path %q not found in maps", payloadPath)
	}

	// Fixed-point: pick up any guard / .bss VMA whose boundary touches a known
	// payload boundary, then extend the boundary set and repeat.
	boundary := make(map[uint64]bool)
	added := make(map[[2]uint64]bool)
	for _, r := range result {
		boundary[r.Start] = true
		boundary[r.End] = true
		added[[2]uint64{r.Start, r.End}] = true
	}
	for {
		grew := false
		for _, r := range ranges {
			key := [2]uint64{r.Start, r.End}
			if added[key] {
				continue
			}
			isGuard := r.Perms == "---p" && r.Path == ""
			isBss := r.Path == "[anon:.bss]"
			if !isGuard && !isBss {
				continue
			}
			if !boundary[r.Start] && !boundary[r.End] {
				continue
			}
			result = append(result, payloadVmaRange{Start: r.Start, End: r.End, Perms: r.Perms, Path: r.Path})
			logx.L.Debug("payload satellite", "start", r.Start, "end", r.End, "perms", r.Perms, "path", r.Path)
			boundary[r.Start] = true
			boundary[r.End] = true
			added[key] = true
			grew = true
		}
		if !grew {
			break
		}
	}
	return result, nil
}

// vmaHideActive gates new KPM hide entries for this run. Resolved once at
// startup by SetMode from the --vma-hide flag. When false, HideProcessVMA
// is a silent no-op and the injector leaves the payload's VMAs visible in
// /proc/<pid>/maps (soinfo unlinking still happens — it is independent of the
// kernel module). ClearUID also has a forced cleanup mode for stale
// kernel-global entries left by earlier runs, even when this run disabled hide.
var vmaHideActive bool

// vmaHideStrict records that the operator passed --vma-hide=always, i.e. demanded
// hiding rather than best-effort. Under strict mode a hide failure is reported
// loudly (Error) instead of as an informational degrade, because the operator's
// stealth assumption no longer holds.
var vmaHideStrict bool

// vmaHideModuleName is the loaded xfqtrace-hide KPM module. It uses the
// session/payload registry ABI for sessions, payload ranges and view filtering.
var vmaHideModuleName = kpm.XfqtraceHideModuleName
var vmaHideRegistry = true

// Usable reports whether KPM VMA hiding is currently active, so callers
// can skip the work and the (otherwise misleading) "hidden" logging.
func Usable() bool { return vmaHideActive }

// Strict reports whether hiding was explicitly demanded (--vma-hide=always),
// so the caller can treat degraded hiding as an error rather than a soft notice.
func Strict() bool { return vmaHideStrict }

func setVmaHideBackendFromProbe() bool {
	name, registry, ok := kpm.SelectVmaHideBackend()
	vmaHideModuleName = name
	vmaHideRegistry = registry
	return ok
}

// SetMode resolves the --vma-hide mode and records whether the injector
// will use a KernelPatch maps-hiding backend: "never" forces it off, "always"
// forces it on, and "auto" enables it only when KernelPatch is ready and a
// supported module is already loaded. It never fails — under "always" with the
// module absent, later control calls just warn rather than aborting injection.
func SetMode(mode string) {
	vmaHideStrict = false
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "never":
		vmaHideActive = false
		logx.L.Info("vma_hide", "mode", "never", "active", false)
	case "always":
		vmaHideActive = true
		vmaHideStrict = true
		setVmaHideBackendFromProbe()
		logx.L.Info("vma_hide", "mode", "always", "active", true, "module", vmaHideModuleName, "registry", vmaHideRegistry)
	default:
		if mode != "" && mode != "auto" {
			logx.L.Warn("unknown --vma-hide value, falling back to auto", "value", mode)
		}
		vmaHideActive = setVmaHideBackendFromProbe()
		logx.L.Info("vma_hide", "mode", "auto", "active", vmaHideActive, "module", vmaHideModuleName, "registry", vmaHideRegistry)
	}
}

func RegisterSession(pid int, uid int, pkg string) error {
	if !vmaHideActive || !vmaHideRegistry {
		return nil
	}
	_, err := kpm.KpmControl(vmaHideModuleName, fmt.Sprintf("session add %d %d %s", pid, uid, pkg))
	if err != nil {
		return fmt.Errorf("%s session add pid=%d uid=%d package=%s: %w", vmaHideModuleName, pid, uid, pkg, err)
	}
	return nil
}

func vmaHidePayloadTag(payloadPath string) string {
	tag := filepath.Base(payloadPath)
	if tag == "." || tag == string(filepath.Separator) || tag == "" {
		tag = "payload"
	}
	tag = strings.NewReplacer(" ", "_", "\t", "_", "\n", "_", "\r", "_", ":", "_", ",", "_").Replace(tag)
	if len(tag) > 80 {
		tag = tag[:80]
	}
	return tag
}

// HideProcessVMA adds one VMA range to xfqtrace-hide's session/payload
// registry so later signal/shadow stages can associate VMAs with the traced
// process.
func HideProcessVMA(pid int, uid int, base uint64, end uint64, tag string) error {
	if !vmaHideActive {
		return nil
	}
	if tag == "" {
		tag = "payload"
	}
	if pid <= 0 {
		return fmt.Errorf("%s payload add needs pid for start=0x%x end=0x%x tag=%s", vmaHideModuleName, base, end, tag)
	}
	_, err := kpm.KpmControl(vmaHideModuleName, fmt.Sprintf("payload add %d 0x%x 0x%x %s", pid, base, end, tag))
	if err != nil {
		return fmt.Errorf("%s payload add pid=%d start=0x%x end=0x%x tag=%s: %w", vmaHideModuleName, pid, base, end, tag, err)
	}
	return nil
}

// ClearUID wipes KPM entries belonging to one app UID. Normal calls
// follow vmaHideActive; force=true is used at injection start to clear stale KPM
// state from previous runs before any stage-map scanning relies on /proc/<pid>/maps
// being complete.
func ClearUID(uid int, force bool) error {
	if !vmaHideActive && !force {
		return nil
	}
	if !vmaHideActive && !setVmaHideBackendFromProbe() {
		return nil
	}
	_, err := kpm.KpmControl(vmaHideModuleName, fmt.Sprintf("clear %d", uid))
	if err != nil {
		return fmt.Errorf("%s clear uid=%d: %w", vmaHideModuleName, uid, err)
	}
	return nil
}

func HidePayloadVMAs(pid int, uid int, payloadPath string, res *SoinfoHideResult) {
	if res == nil || !vmaHideActive {
		return
	}
	vmaRanges, err := findPayloadVmaRanges(pid, payloadPath)
	if err != nil {
		logx.L.Warn("find payload VMA ranges failed", "error", err)
	}
	res.VmaRanges = len(vmaRanges)
	var vmaBase, vmaEnd uint64
	hidden := 0
	for _, vr := range vmaRanges {
		if vmaBase == 0 || vr.Start < vmaBase {
			vmaBase = vr.Start
		}
		if vr.End > vmaEnd {
			vmaEnd = vr.End
		}
		if err := HideProcessVMA(pid, uid, vr.Start, vr.End, vmaHidePayloadTag(payloadPath)); err != nil {
			logx.L.Warn("vma_hide failed", "start", vr.Start, "end", vr.End, "error", err)
		} else {
			logx.L.Debug("vma hidden", "start", vr.Start, "end", vr.End, "perms", vr.Perms)
			hidden++
		}
	}
	res.VmaHidden = hidden
	logx.L.Info("payload vmas hidden", "count", hidden, "of", res.VmaRanges, "base", vmaBase, "end", vmaEnd)
}
