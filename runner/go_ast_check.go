package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Violation describes a single Stage 0 Go AST or native-file policy violation.
type Violation struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// Report is emitted as JSON to stdout; exit code is 0 when Passed is true, 1 otherwise.
type Report struct {
	Passed     bool        `json:"passed"`
	FilesCount int         `json:"files_scanned"`
	Violations []Violation `json:"violations"`
}

var forbiddenNativeExts = map[string]bool{
	".s":    true,
	".S":    true,
	".c":    true,
	".h":    true,
	".cc":   true,
	".cpp":  true,
	".cxx":  true,
	".syso": true,
}

var safeBuiltinCalls = map[string]bool{
	"make":       true,
	"new":        true,
	"len":        true,
	"cap":        true,
	"complex":    true,
	"real":       true,
	"imag":       true,
	"min":        true,
	"max":        true,
	"append":     true,
	"string":     true,
	"byte":       true,
	"rune":       true,
	"bool":       true,
	"int":        true,
	"int8":       true,
	"int16":      true,
	"int32":      true,
	"int64":      true,
	"uint":       true,
	"uint8":      true,
	"uint16":     true,
	"uint32":     true,
	"uint64":     true,
	"uintptr":    true,
	"float32":    true,
	"float64":    true,
	"complex64":  true,
	"complex128": true,
	"any":        true,
}

// safePureConstructors lists strictly side-effect-free stdlib constructors permitted in
// package-level `var` initializers, keyed by canonical Go import path (never local alias).
var safePureConstructors = map[string]map[string]bool{
	"errors":   {"New": true},
	"fmt":      {"Errorf": true},
	"regexp":   {"MustCompile": true, "MustCompilePOSIX": true},
	"strings":  {"NewReplacer": true, "NewReader": true},
	"bytes":    {"NewReader": true, "NewBuffer": true, "NewBufferString": true},
	"math/big": {"NewInt": true, "NewFloat": true, "NewRat": true},
	"time":     {"Date": true, "FixedZone": true, "ParseDuration": true},
	"net/http": {"StatusText": true},
}

func importPathByLocalName(f *ast.File) map[string]string {
	m := make(map[string]string, len(f.Imports))
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		rawPath := strings.Trim(imp.Path.Value, `"`)
		if rawPath == "" {
			continue
		}
		local := ""
		if imp.Name != nil {
			local = imp.Name.Name
		} else {
			parts := strings.Split(rawPath, "/")
			local = parts[len(parts)-1]
		}
		if local != "" && local != "_" && local != "." {
			m[local] = rawPath
		}
	}
	return m
}

// safeStdlibNamedTypes lists side-effect-free stdlib named types permitted in 1-arg
// package-level `var` type conversions (e.g. `time.Duration(5)`), keyed by canonical import path.
var safeStdlibNamedTypes = map[string]map[string]bool{
	"time":     {"Duration": true, "Month": true, "Weekday": true},
	"os":       {"FileMode": true},
	"io/fs":    {"FileMode": true},
	"net/http": {"HandlerFunc": true, "Dir": true},
	"reflect":  {"Kind": true, "ChanDir": true},
	"syscall":  {"Errno": true, "Signal": true},
}

var dirTypeCache = map[string]map[string]bool{}

// collectPackageTypes scans all sibling .go files in `dir` for `type Name ...` declarations
// so single-argument named type conversions (e.g. `Mode("default")`) are distinguished from function calls.
func collectPackageTypes(dir string) map[string]bool {
	if cached, ok := dirTypeCache[dir]; ok {
		return cached
	}
	types := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err == nil {
		fset := token.NewFileSet()
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, 0)
			if err != nil {
				continue
			}
			for _, decl := range f.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, spec := range gd.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name != nil {
						types[ts.Name.Name] = true
					}
				}
			}
		}
	}
	dirTypeCache[dir] = types
	return types
}

func isAllowedPkgVarCall(call *ast.CallExpr, imports map[string]string, pkgTypes map[string]bool) (bool, string) {
	switch fn := call.Fun.(type) {
	case *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.StructType, *ast.InterfaceType:
		// Type conversion such as `[]byte("hello")`.
		return true, ""
	case *ast.ParenExpr:
		// Parenthesized type conversion such as `(*T)(nil)`.
		if _, isStar := fn.X.(*ast.StarExpr); isStar {
			return true, ""
		}
		return false, "package-level var invokes parenthesized expression (init-equivalent side effect)"
	case *ast.FuncLit:
		return false, "package-level var invokes anonymous function literal (init-equivalent side effect)"
	case *ast.Ident:
		if safeBuiltinCalls[fn.Name] {
			return true, ""
		}
		if len(call.Args) == 1 && pkgTypes[fn.Name] {
			// Named type conversion such as `type Mode string; var DefaultMode = Mode("default")`.
			// Note: ast.Inspect still descends into call.Args[0], rejecting `Mode(evil())`.
			return true, ""
		}
		return false, fmt.Sprintf("package-level var invokes named function %q during init (disallowed by H-1)", fn.Name)
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			if impPath, imported := imports[id.Name]; imported {
				if allowedFns, okPkg := safePureConstructors[impPath]; okPkg && allowedFns[fn.Sel.Name] {
					return true, ""
				}
				if len(call.Args) == 1 {
					if allowedTypes, okPkg := safeStdlibNamedTypes[impPath]; okPkg && allowedTypes[fn.Sel.Name] {
						return true, ""
					}
				}
				return false, fmt.Sprintf("package-level var invokes %s.%s (import %q) during init", id.Name, fn.Sel.Name, impPath)
			}
			return false, fmt.Sprintf("package-level var invokes %s.%s during init", id.Name, fn.Sel.Name)
		}
		return false, "package-level var invokes selector call during init"
	default:
		return false, "package-level var invokes function expression during init"
	}
}

func exprContainsCallOrFuncLit(expr ast.Expr, imports map[string]string, pkgTypes map[string]bool) (bool, string) {
	found := false
	reason := ""
	ast.Inspect(expr, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		// Do not descend into non-invoked function literal bodies (e.g., `var fn = func() { ... }`),
		// because those are definitions, not init-time invocations.
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if okCall, denyReason := isAllowedPkgVarCall(call, imports, pkgTypes); !okCall {
				found = true
				reason = denyReason
				return false
			}
		}
		return true
	})
	return found, reason
}

func matchesErrPkgAllowlist(rel, pkgName string, allowEntries []string) bool {
	for _, entry := range allowEntries {
		if entry == "" {
			continue
		}
		if pkgName == entry || pkgName == entry+"_test" {
			return true
		}
		clean := strings.TrimSuffix(filepath.ToSlash(entry), "/")
		if rel == clean || strings.HasPrefix(rel, clean+"/") {
			return true
		}
	}
	return false
}

func scanFile(
	fset *token.FileSet,
	path string,
	rel string,
	allowedInit map[string]bool,
	banStubErr bool,
	errPkgAllow []string,
	report *Report,
) {
	ext := filepath.Ext(filepath.Base(path))
	if forbiddenNativeExts[ext] {
		report.FilesCount++
		report.Violations = append(report.Violations, Violation{
			File:   rel,
			Line:   1,
			Rule:   "go_native_asm_or_c_file_forbidden",
			Detail: fmt.Sprintf("native assembly/C/object file %q is forbidden in untrusted PR code", rel),
		})
		return
	}

	if !strings.HasSuffix(filepath.Base(path), ".go") {
		return
	}

	report.FilesCount++

	f, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if parseErr != nil {
		report.Violations = append(report.Violations, Violation{
			File:   rel,
			Line:   1,
			Rule:   "go_parse_error",
			Detail: parseErr.Error(),
		})
		return
	}

	imports := importPathByLocalName(f)

	// 1. Check compiler directives in all comments (//go:linkname, //go:cgo_*, //go:noescape, //go:embed, //go:wasmimport, etc.)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			txt := strings.TrimSpace(c.Text)
			if strings.HasPrefix(txt, "//go:linkname") {
				pos := fset.Position(c.Pos())
				report.Violations = append(report.Violations, Violation{
					File:   rel,
					Line:   pos.Line,
					Rule:   "go_linkname_forbidden",
					Detail: txt,
				})
			} else if strings.HasPrefix(txt, "//go:cgo_") ||
				strings.HasPrefix(txt, "//go:noescape") ||
				strings.HasPrefix(txt, "//go:uintptrescapes") ||
				strings.HasPrefix(txt, "//go:wasmimport") ||
				(strings.HasPrefix(txt, "//go:embed") && !(rel == "version.go" && txt == "//go:embed VERSION")) {
				pos := fset.Position(c.Pos())
				report.Violations = append(report.Violations, Violation{
					File:   rel,
					Line:   pos.Line,
					Rule:   "go_unsafe_directive_forbidden",
					Detail: txt,
				})
			}
		}
	}

	// 2. Check for import "C" (cgo)
	for _, imp := range f.Imports {
		if imp.Path != nil && strings.Trim(imp.Path.Value, `"`) == "C" {
			pos := fset.Position(imp.Pos())
			report.Violations = append(report.Violations, Violation{
				File:   rel,
				Line:   pos.Line,
				Rule:   "go_cgo_import_forbidden",
				Detail: `import "C" is forbidden in untrusted PR code`,
			})
		}
	}

	// 3. Check for unapproved func init() AND package-level var init-equivalent side effects
	pkgTypes := collectPackageTypes(filepath.Dir(path))
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil && d.Name.Name == "init" {
				if !allowedInit[rel] {
					pos := fset.Position(d.Pos())
					report.Violations = append(report.Violations, Violation{
						File:   rel,
						Line:   pos.Line,
						Rule:   "go_unapproved_init_forbidden",
						Detail: "unapproved func init() hook detected in PR code",
					})
				}
			}
		case *ast.GenDecl:
			if d.Tok != token.VAR || allowedInit[rel] {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					if bad, reason := exprContainsCallOrFuncLit(val, imports, pkgTypes); bad {
						pos := fset.Position(val.Pos())
						report.Violations = append(report.Violations, Violation{
							File:   rel,
							Line:   pos.Line,
							Rule:   "go_pkg_var_init_hook_forbidden",
							Detail: reason,
						})
					}
				}
			}
		}
	}

	// 4. G3 Design smoke-test ban: reject runtime ErrNotImplemented references/assertions inside *_test.go
	// Design/Shape stub smoke tests must verify compile-time signatures only (e.g., `var _ func(...) = pkg.Fn`).
	isTestFile := strings.HasSuffix(rel, "_test.go")
	if banStubErr && isTestFile {
		pkgName := ""
		if f.Name != nil {
			pkgName = f.Name.Name
		}
		if !matchesErrPkgAllowlist(rel, pkgName, errPkgAllow) {
			seenLines := map[int]bool{}
			ast.Inspect(f, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || id.Name != "ErrNotImplemented" {
					return true
				}
				line := fset.Position(id.Pos()).Line
				if !seenLines[line] {
					seenLines[line] = true
					report.Violations = append(report.Violations, Violation{
						File:   rel,
						Line:   line,
						Rule:   "go_stub_err_not_implemented_forbidden",
						Detail: "G3 design smoke-test ban: runtime ErrNotImplemented reference/assertion prohibited in *_test.go; verify compile-time signatures only (e.g., `var _ func(...) = pkg.Impl`)",
					})
				}
				return true
			})
		}
	}
}

func main() {
	allowInitCSV := flag.String("allow-init", "", "comma-separated relative file paths allowed to define func init()")
	rootDir := flag.String("root", ".", "workspace root directory to scan (used when no positional file args are given)")
	banStubErr := flag.Bool(
		"ban-stub-err-not-implemented",
		false,
		"G3 design smoke-test ban: reject runtime ErrNotImplemented references inside *_test.go",
	)
	errPkgAllowCSV := flag.String(
		"err-pkg-allowlist",
		"",
		"optional comma-separated package names or path prefixes exempted from -ban-stub-err-not-implemented",
	)
	flag.Parse()

	allowedInit := map[string]bool{}
	for _, p := range strings.Split(*allowInitCSV, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			allowedInit[filepath.ToSlash(filepath.Clean(p))] = true
		}
	}

	var errPkgAllow []string
	for _, p := range strings.Split(*errPkgAllowCSV, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			errPkgAllow = append(errPkgAllow, p)
		}
	}

	report := Report{
		Passed:     true,
		Violations: []Violation{},
	}

	fset := token.NewFileSet()
	posArgs := flag.Args()

	if len(posArgs) > 0 {
		for _, path := range posArgs {
			if _, err := os.Stat(path); os.IsNotExist(err) {
				continue
			}
			rel := path
			if r, err := filepath.Rel(*rootDir, path); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}
			rel = filepath.ToSlash(filepath.Clean(rel))
			scanFile(fset, path, rel, allowedInit, *banStubErr, errPkgAllow, &report)
		}
	} else {
		err := filepath.WalkDir(*rootDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "target" || name == "node_modules" || name == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(*rootDir, path)
			if err != nil {
				rel = path
			}
			rel = filepath.ToSlash(filepath.Clean(rel))
			scanFile(fset, path, rel, allowedInit, *banStubErr, errPkgAllow, &report)
			return nil
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "walk error: %v\n", err)
			os.Exit(2)
		}
	}

	report.Passed = len(report.Violations) == 0
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "encode error: %v\n", err)
		os.Exit(2)
	}
	if !report.Passed {
		os.Exit(1)
	}
}
