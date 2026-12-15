package codegraph

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

type rawImport struct {
	Spec  string
	Alias string
	Line  int
}

type rawCall struct {
	Func  string
	Alias string
	Line  int
}

type rawSymbol struct {
	Name      string
	Kind      string
	Exported  bool
	StartLine int
	EndLine   int
	Calls     []rawCall
}

type parsedFile struct {
	RelPath  string
	Language string
	Lines    int
	Imports  []rawImport
	Symbols  []rawSymbol
}

func languageForPath(rel string) string {
	switch strings.ToLower(path.Ext(rel)) {
	case ".go":
		return "Go"
	case ".ts", ".tsx":
		return "TypeScript"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	case ".py":
		return "Python"
	}
	return ""
}

func parseSource(rel string, src []byte) (parsedFile, error) {
	lang := languageForPath(rel)
	out := parsedFile{
		RelPath:  rel,
		Language: lang,
		Lines:    countLines(src),
	}
	switch lang {
	case "Go":
		return parseGoFile(rel, src, out)
	case "TypeScript", "JavaScript":
		parseJSFile(rel, src, &out)
		return out, nil
	case "Python":
		parsePythonFile(rel, src, &out)
		return out, nil
	}
	return out, nil
}

func countLines(src []byte) int {
	if len(src) == 0 {
		return 0
	}
	n := 1
	for _, b := range src {
		if b == '\n' {
			n++
		}
	}
	if src[len(src)-1] == '\n' {
		n--
	}
	return n
}

func parseGoFile(rel string, src []byte, out parsedFile) (parsedFile, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return out, err
	}
	for _, imp := range file.Imports {
		spec, unquoteErr := strconv.Unquote(imp.Path.Value)
		if unquoteErr != nil || spec == "" {
			continue
		}
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		out.Imports = append(out.Imports, rawImport{
			Spec:  spec,
			Alias: alias,
			Line:  fset.Position(imp.Pos()).Line,
		})
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			kind := "function"
			if d.Recv != nil && len(d.Recv.List) > 0 {
				kind = "method"
				if recv := receiverName(d.Recv.List[0].Type); recv != "" {
					name = recv + "." + name
				}
			}
			sym := rawSymbol{
				Name:      name,
				Kind:      kind,
				Exported:  ast.IsExported(d.Name.Name),
				StartLine: fset.Position(d.Pos()).Line,
				EndLine:   fset.Position(d.End()).Line,
			}
			if d.Body != nil {
				ast.Inspect(d.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || len(sym.Calls) >= 24 {
						return true
					}
					switch fun := call.Fun.(type) {
					case *ast.Ident:
						sym.Calls = append(sym.Calls, rawCall{Func: fun.Name, Line: fset.Position(call.Pos()).Line})
					case *ast.SelectorExpr:
						if ident, ok := fun.X.(*ast.Ident); ok {
							sym.Calls = append(sym.Calls, rawCall{Alias: ident.Name, Func: fun.Sel.Name, Line: fset.Position(call.Pos()).Line})
						}
					}
					return true
				})
			}
			out.Symbols = append(out.Symbols, sym)
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				out.Symbols = append(out.Symbols, rawSymbol{
					Name:      ts.Name.Name,
					Kind:      "type",
					Exported:  ast.IsExported(ts.Name.Name),
					StartLine: fset.Position(ts.Pos()).Line,
					EndLine:   fset.Position(ts.End()).Line,
				})
			}
		}
	}
	return out, nil
}

func receiverName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.IndexExpr:
		return receiverName(t.X)
	case *ast.IndexListExpr:
		return receiverName(t.X)
	}
	return ""
}

var (
	reJSImportLine     = regexp.MustCompile(`^\s*import\s+(?:type\s+)?(?:[^'"]*\s+from\s+)?['"]([^'"]+)['"]`)
	reJSExportFromLine = regexp.MustCompile(`^\s*export\s+.*?\s+from\s+['"]([^'"]+)['"]`)
	reJSDynamicImport  = regexp.MustCompile(`(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)`)
	reJSExportFunc     = regexp.MustCompile(`^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)`)
	reJSExportClass    = regexp.MustCompile(`^\s*export\s+(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)`)
	reJSExportVar      = regexp.MustCompile(`^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)`)
	reJSExportType     = regexp.MustCompile(`^\s*export\s+(?:type|interface|enum)\s+([A-Za-z_$][\w$]*)`)
	reJSPlainFunc      = regexp.MustCompile(`^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)`)
	reJSPlainClass     = regexp.MustCompile(`^class\s+([A-Za-z_$][\w$]*)`)
)

func parseJSFile(rel string, src []byte, out *parsedFile) {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	seenImport := map[string]bool{}
	addImport := func(spec string, line int) {
		if spec == "" {
			return
		}
		key := spec + "\x00" + strconv.Itoa(line)
		if seenImport[key] {
			return
		}
		seenImport[key] = true
		out.Imports = append(out.Imports, rawImport{Spec: spec, Line: line})
	}
	for i, line := range lines {
		lineNo := i + 1
		if m := reJSImportLine.FindStringSubmatch(line); len(m) == 2 {
			addImport(m[1], lineNo)
		} else if m := reJSExportFromLine.FindStringSubmatch(line); len(m) == 2 {
			addImport(m[1], lineNo)
		}
		for _, m := range reJSDynamicImport.FindAllStringSubmatch(line, -1) {
			if len(m) == 2 {
				addImport(m[1], lineNo)
			}
		}
		if m := reJSExportFunc.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "function", Exported: true, StartLine: lineNo, EndLine: lineNo})
		} else if m := reJSExportClass.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "class", Exported: true, StartLine: lineNo, EndLine: lineNo})
		} else if m := reJSExportVar.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "variable", Exported: true, StartLine: lineNo, EndLine: lineNo})
		} else if m := reJSExportType.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "type", Exported: true, StartLine: lineNo, EndLine: lineNo})
		}
	}
	if len(out.Symbols) > 0 {
		return
	}
	for i, line := range lines {
		lineNo := i + 1
		if m := reJSPlainFunc.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "function", StartLine: lineNo, EndLine: lineNo})
		} else if m := reJSPlainClass.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{Name: m[1], Kind: "class", StartLine: lineNo, EndLine: lineNo})
		}
	}
}

var (
	rePyImport     = regexp.MustCompile(`^\s*import\s+(.+)$`)
	rePyFrom       = regexp.MustCompile(`^\s*from\s+([.\w]+)\s+import\s+`)
	rePyDef        = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	rePyClass      = regexp.MustCompile(`^class\s+([A-Za-z_]\w*)`)
	rePyModuleName = regexp.MustCompile(`^[A-Za-z_][\w.]*$`)
)

func parsePythonFile(rel string, src []byte, out *parsedFile) {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	for i, line := range lines {
		lineNo := i + 1
		if m := rePyFrom.FindStringSubmatch(line); len(m) == 2 {
			if !strings.HasPrefix(m[1], ".") {
				out.Imports = append(out.Imports, rawImport{Spec: m[1], Line: lineNo})
			}
		} else if m := rePyImport.FindStringSubmatch(line); len(m) == 2 {
			for _, part := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) == 0 {
					continue
				}
				if rePyModuleName.MatchString(fields[0]) {
					out.Imports = append(out.Imports, rawImport{Spec: fields[0], Line: lineNo})
				}
			}
		}
		if m := rePyDef.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{
				Name:      m[1],
				Kind:      "function",
				Exported:  !strings.HasPrefix(m[1], "_"),
				StartLine: lineNo,
				EndLine:   pythonBlockEnd(lines, i),
			})
		} else if m := rePyClass.FindStringSubmatch(line); len(m) == 2 {
			out.Symbols = append(out.Symbols, rawSymbol{
				Name:      m[1],
				Kind:      "class",
				Exported:  !strings.HasPrefix(m[1], "_"),
				StartLine: lineNo,
				EndLine:   pythonBlockEnd(lines, i),
			})
		}
	}
}

func pythonBlockEnd(lines []string, start int) int {
	end := start + 1
	for i := start + 1; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			end = i + 1
			continue
		}
		break
	}
	return end
}
