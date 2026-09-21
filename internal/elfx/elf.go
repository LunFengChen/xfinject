package elfx

import (
	"debug/elf"
	"fmt"
	"os"
	"strings"

	"github.com/LunFengChen/xfinject/internal/procfs"
)

// FindSymbolOffset returns the file/load offset of the named symbol.
// Searches dynamic symbols first, then the regular symbol table.
func FindSymbolOffset(libPath string, symbolName string) (uint64, error) {
	f, err := os.Open(libPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	ef, err := elf.NewFile(f)
	if err != nil {
		return 0, err
	}

	if symbols, err := ef.DynamicSymbols(); err == nil {
		for _, sym := range symbols {
			if sym.Name == symbolName {
				return sym.Value, nil
			}
		}
	}
	if symbols, err := ef.Symbols(); err == nil {
		for _, sym := range symbols {
			if sym.Name == symbolName {
				return sym.Value, nil
			}
		}
	}
	return 0, fmt.Errorf("symbol %s not found in %s", symbolName, libPath)
}

// FindSymbolSize returns the ELF symbol size when available. A size of zero is
// valid for stripped/limited symbol tables and means the caller cannot use it as
// a hard bounds check.
func FindSymbolSize(libPath string, symbolName string) (uint64, error) {
	f, err := os.Open(libPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	ef, err := elf.NewFile(f)
	if err != nil {
		return 0, err
	}

	if symbols, err := ef.DynamicSymbols(); err == nil {
		for _, sym := range symbols {
			if sym.Name == symbolName {
				return sym.Size, nil
			}
		}
	}
	if symbols, err := ef.Symbols(); err == nil {
		for _, sym := range symbols {
			if sym.Name == symbolName {
				return sym.Size, nil
			}
		}
	}
	return 0, fmt.Errorf("symbol %s not found in %s", symbolName, libPath)
}

// NamedSymbol is an ELF symbol name plus st_size.
type NamedSymbol struct {
	Name string
	Size uint64
}

func collectFunctionSymbols(symbols []elf.Symbol, seen map[string]bool, out []NamedSymbol) []NamedSymbol {
	for _, sym := range symbols {
		if elf.ST_TYPE(sym.Info) != elf.STT_FUNC {
			continue
		}
		bind := elf.ST_BIND(sym.Info)
		if bind != elf.STB_GLOBAL && bind != elf.STB_WEAK {
			continue
		}
		if sym.Name == "" || strings.HasPrefix(sym.Name, "$") || sym.Value == 0 {
			continue
		}
		if seen[sym.Name] {
			continue
		}
		seen[sym.Name] = true
		out = append(out, NamedSymbol{Name: sym.Name, Size: sym.Size})
	}
	return out
}

// FindFunctionSymbols lists global/weak FUNC symbols in libPath. Callers pick a
// code cave by size instead of baking in a particular C++ overload.
func FindFunctionSymbols(libPath string) ([]NamedSymbol, error) {
	f, err := os.Open(libPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ef, err := elf.NewFile(f)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var out []NamedSymbol
	if symbols, err := ef.DynamicSymbols(); err == nil {
		out = collectFunctionSymbols(symbols, seen, out)
	}
	if symbols, err := ef.Symbols(); err == nil {
		out = collectFunctionSymbols(symbols, seen, out)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no function symbols in %s", libPath)
	}
	return out, nil
}

// FindSymbolOffsetPrefix finds a symbol by prefix match. Needed for LLVM-suffixed
// local symbols like "__dl__ZL6solist.llvm.XXXXX".
func FindSymbolOffsetPrefix(libPath string, prefix string) (uint64, string, error) {
	f, err := os.Open(libPath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	ef, err := elf.NewFile(f)
	if err != nil {
		return 0, "", err
	}

	if symbols, err := ef.Symbols(); err == nil {
		for _, sym := range symbols {
			if strings.HasPrefix(sym.Name, prefix) && sym.Value != 0 {
				return sym.Value, sym.Name, nil
			}
		}
	}
	if symbols, err := ef.DynamicSymbols(); err == nil {
		for _, sym := range symbols {
			if strings.HasPrefix(sym.Name, prefix) && sym.Value != 0 {
				return sym.Value, sym.Name, nil
			}
		}
	}
	return 0, "", fmt.Errorf("symbol with prefix %s not found in %s", prefix, libPath)
}

// FindSymbolAddress resolves a symbol to its runtime address in the target process,
// by combining the module's load base (from /proc/<pid>/maps) with the symbol's
// file offset (from the on-disk ELF).
func FindSymbolAddress(pid int, libPath string, libName string, symbolName string) (uint64, error) {
	base, err := procfs.GetModuleBase(pid, libName)
	if err != nil {
		return 0, err
	}
	offset, err := FindSymbolOffset(libPath, symbolName)
	if err != nil {
		return 0, err
	}
	return base + offset, nil
}
