package i18n

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"attackcanvas/internal/graph"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"Нет записи CAA":                           "No CAA record",
		"найдено поддоменов: 12":                   "subdomains found: 12",
		"Доступна карта исходного кода: /a.js.map": "Source map is public: /a.js.map",
		"запрос CAA не удался, проверка пропущена: страница не ответила за 5s":          "the CAA lookup failed, the check was skipped: the page did not answer within 5s",
		"https://пример.рф/.env открыт — могут быть раскрыты секретные ключи и пароли.": "https://пример.рф/.env is public — secret keys and passwords may be exposed.",
		"Заголовок чужого сайта": "Заголовок чужого сайта",
		"plain": "plain",
		"":      "",
	} {
		if got := Text(EN, in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if got := Text(RU, in); got != in {
			t.Errorf("Russian output changed: %q", got)
		}
	}
}

func TestCatalogIsConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range catalog {
		if seen[p[0]] {
			t.Errorf("duplicate: %q", p[0])
		}
		seen[p[0]] = true
		if a, b := placeholder.FindAllString(p[0], -1), placeholder.FindAllString(p[1], -1); strings.Join(a, " ") != strings.Join(b, " ") {
			t.Errorf("placeholders differ: %q / %q", p[0], p[1])
		}
		if regexp.MustCompile(`[а-яА-ЯёЁ]`).MatchString(p[1]) || strings.TrimSpace(p[1]) == "" {
			t.Errorf("not English: %q", p[1])
		}
	}
}

func TestDeltaKeepsUserTextAndSource(t *testing.T) {
	n := &graph.Node{ID: "finding:caa-missing:a.com", Label: "Нет записи CAA", Props: map[string]any{
		"pentester_note": "Проверено", "pentester_tags": "Уязвимо, Проверено", "severity": "info", "n": 3}}
	d := graph.Delta{Nodes: []*graph.Node{n, nil}}
	got := Delta(EN, d).Nodes[0]
	if got.Label != "No CAA record" || got.Props["pentester_note"] != "Проверено" || got.Props["pentester_tags"] != "Vulnerable, Checked" || got.Props["n"] != 3 {
		t.Errorf("got %+v", got)
	}
	if n.Label != "Нет записи CAA" || n.Props["pentester_tags"] != "Уязвимо, Проверено" {
		t.Error("the original graph was modified")
	}
}

func TestJSON(t *testing.T) {
	in := `{"error":"сканирование уже выполняется","note":"Проверено","name":"Проверено","big":12345678901234567890,"list":["без изменений"]}`
	var got map[string]any
	if err := json.Unmarshal(JSON(EN, []byte(in), "name"), &got); err != nil {
		t.Fatal(err)
	}
	if got["error"] != "a scan is already running" || got["note"] != "Проверено" || got["name"] != "Проверено" || got["list"].([]any)[0] != "no changes" {
		t.Errorf("got %v", got)
	}
	if !strings.Contains(string(JSON(EN, []byte(in))), "12345678901234567890") {
		t.Error("number lost precision")
	}
	if s := "not json ы"; string(JSON(EN, []byte(s))) != s {
		t.Error("invalid JSON must pass through")
	}
}

func TestFromEnv(t *testing.T) {
	for _, c := range []struct{ forced, lcAll, lang, want string }{
		{"", "", "ru_RU.UTF-8", RU}, {"", "", "uz_UZ.UTF-8", EN}, {"", "", "", EN}, {"", "C", "ru_RU", EN}, {"ru", "C", "", RU}, {"en", "", "ru_RU", EN},
	} {
		t.Setenv("ATTACKCANVAS_LANG", c.forced)
		t.Setenv("LC_ALL", c.lcAll)
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", c.lang)
		if got := FromEnv(); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}
