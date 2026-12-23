package i18n

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Russian words the program looks for in OTHER people's text (soft-404 pages,
// pasted scope files) or in its own tag labels; they are never shown.
var notMessages = map[string]bool{
	"в scope": true, "в области": true, "вне scope": true, "вне области": true,
	"не найдено": true, "страница не найдена": true, "ложн": true,
}

var russian = regexp.MustCompile(`[а-яА-ЯёЁ]`)

// flatten renders a string expression as a template: literals stay, everything
// computed becomes {}.
func flatten(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, _ := strconv.Unquote(x.Value)
			return s
		}
	case *ast.ParenExpr:
		return flatten(x.X)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return flatten(x.X) + flatten(x.Y)
		}
	}
	return "{}"
}

// messages collects every Russian message in the program's source.
func messages(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := filepath.Join("..", "..")
	files := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n == ".git" || n == "i18n" || n == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(files, p, nil, 0)
		if err != nil {
			return err
		}
		var visit func(ast.Node) bool
		visit = func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if s := flatten(x); russian.MatchString(s) {
					out[s] = p
				}
				return false
			case *ast.BinaryExpr:
				if x.Op != token.ADD {
					return true
				}
				if s := flatten(x); russian.MatchString(s) {
					out[s] = p
				}
				var inside func(ast.Expr)
				inside = func(e ast.Expr) { // messages nested in the computed parts
					switch y := e.(type) {
					case *ast.BinaryExpr:
						inside(y.X)
						inside(y.Y)
					case *ast.BasicLit:
					default:
						ast.Inspect(e, visit)
					}
				}
				inside(x)
				return false
			}
			return true
		}
		ast.Inspect(f, visit)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every message must come out in English, with or without values filled in.
func TestEveryMessageIsTranslated(t *testing.T) {
	all := messages(t)
	b, err := os.ReadFile(filepath.Join("..", "scan", "checks", "exposed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var checks []struct{ Name, Description string }
	if err := json.Unmarshal(b, &checks); err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		all[c.Name], all[c.Description] = "exposed.json", "exposed.json"
	}
	if len(all) < 250 {
		t.Fatalf("only %d messages found: the collector is broken", len(all))
	}
	for msg, file := range all {
		if notMessages[msg] {
			continue
		}
		if _, ok := exact[msg]; ok {
			continue // a format string, translated before it is filled in
		}
		filled := placeholder.ReplaceAllString(msg, "X1")
		if strings.HasPrefix(filled, " ") {
			filled = "X1" + filled // a suffix appended to another message
		}
		if got := Text(EN, filled); russian.MatchString(got) {
			t.Errorf("%s: no English for %q", file, msg)
		}
	}
}
