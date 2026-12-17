package spawn

import (
	"fmt"
	"strings"

	"github.com/LunFengChen/xfinject/internal/elfx"
)

// ValidateSetArgV0Size rejects a setArgV0 that cannot hold a 4-byte B.
func ValidateSetArgV0Size(symbolSize uint64) error {
	if symbolSize > 0 && symbolSize < 4 {
		return fmt.Errorf("setArgV0 symbol size %d is smaller than a 4-byte branch", symbolSize)
	}
	return nil
}

// WantedProcessName is the exact argv0 the spawn path accepts.
func WantedProcessName(pkgName, processName string) string {
	if processName != "" {
		return processName
	}
	return pkgName
}

type ChildClass int

const (
	ChildWait ChildClass = iota
	ChildAccept
	ChildReject
)

// ClassifyChild decides whether a zygote child is ours, someone else's, or
// still settling argv0/uid.
func ClassifyChild(pkgName, processName, argv0 string, argvOK bool, procUID int, uidOK bool, targetUID int) (ChildClass, string) {
	wanted := WantedProcessName(pkgName, processName)
	if uidOK && targetUID > 0 && procUID != targetUID {
		return ChildReject, "uid-mismatch"
	}
	if argvOK && argv0 != "" {
		if argv0 == wanted {
			if !uidOK {
				return ChildWait, "name-matched-waiting-uid"
			}
			if procUID == targetUID {
				return ChildAccept, "name-and-uid"
			}
			return ChildReject, "uid-mismatch"
		}
		return ChildReject, "name-mismatch"
	}
	if processName != "" {
		return ChildWait, "waiting-process-name"
	}
	if uidOK && targetUID > 0 && procUID == targetUID {
		return ChildAccept, "uid-fallback"
	}
	return ChildWait, "waiting-uid"
}

// startVm cave tokens stay stable across the one-bool / two-bool overloads.
// Itanium keeps these identifier spellings inside the mangled name.
var startVmTokens = []string{"startVm", "AndroidRuntime", "JavaVM", "JNIEnv"}

func FilterSymbolsContaining(cands []elfx.NamedSymbol, token string) []elfx.NamedSymbol {
	var out []elfx.NamedSymbol
	for _, cand := range cands {
		if strings.Contains(cand.Name, token) {
			out = append(out, cand)
		}
	}
	return out
}

func FilterStartVmSymbols(cands []elfx.NamedSymbol) []elfx.NamedSymbol {
	out := cands
	for _, token := range startVmTokens {
		out = FilterSymbolsContaining(out, token)
	}
	return out
}

// PickStartVmSymbol keeps symbols that look like AndroidRuntime::startVm(
// JavaVM**, JNIEnv**, ...), then picks the largest one that fits minSize.
func PickStartVmSymbol(cands []elfx.NamedSymbol, minSize uint64, skip map[string]bool) (string, uint64, bool) {
	name, sz, err := PickCodeCaveSymbol(FilterStartVmSymbols(cands), minSize, skip)
	if err != nil {
		return "", 0, false
	}
	return name, sz, true
}

// PickCodeCaveSymbol chooses the largest function that can hold minSize bytes.
func PickCodeCaveSymbol(cands []elfx.NamedSymbol, minSize uint64, exclude map[string]bool) (string, uint64, error) {
	var best *elfx.NamedSymbol
	var tooSmall *elfx.NamedSymbol
	for i := range cands {
		cand := &cands[i]
		if cand.Name == "" || exclude[cand.Name] {
			continue
		}
		if cand.Size > 0 && cand.Size < minSize {
			if tooSmall == nil || cand.Size > tooSmall.Size {
				tooSmall = cand
			}
			continue
		}
		if best == nil || cand.Size > best.Size {
			best = cand
		}
	}
	if best != nil {
		return best.Name, best.Size, nil
	}
	if tooSmall != nil {
		return "", 0, fmt.Errorf("code patch size %d exceeds largest usable function %s size %d", minSize, tooSmall.Name, tooSmall.Size)
	}
	return "", 0, fmt.Errorf("no function large enough for %d-byte code cave", minSize)
}

// ResolveStageCodeCave prefers AndroidRuntime::startVm, then the largest
// remaining function. The bool is true when startVm was unavailable.
func ResolveStageCodeCave(libPath string, minSize uint64, exclude ...string) (string, uint64, bool, error) {
	cands, err := elfx.FindFunctionSymbols(libPath)
	if err != nil {
		return "", 0, false, fmt.Errorf("resolve stage code cave in %s: %w", libPath, err)
	}
	skip := make(map[string]bool, len(exclude))
	for _, name := range exclude {
		if name != "" {
			skip[name] = true
		}
	}
	if name, sz, ok := PickStartVmSymbol(cands, minSize, skip); ok {
		return name, sz, false, nil
	}
	sym, sz, err := PickCodeCaveSymbol(cands, minSize, skip)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w in %s", err, libPath)
	}
	return sym, sz, true, nil
}
