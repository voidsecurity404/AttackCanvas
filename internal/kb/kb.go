// Package kb is the knowledge base behind findings: for each kind of finding,
// its CWE, its OWASP Top 10 category and how to fix it. Texts are Russian
// source strings, translated on output like every other message.
package kb

import "strings"

// Entry describes one kind of finding.
type Entry struct {
	CWE   string `json:"cwe,omitempty"`   // "CWE-538"
	OWASP string `json:"owasp,omitempty"` // "A05:2021 Security Misconfiguration"
	Fix   string `json:"fix,omitempty"`   // what the owner should do
}

const (
	accessControl = "A01:2021 Broken Access Control"
	crypto        = "A02:2021 Cryptographic Failures"
	misconfig     = "A05:2021 Security Misconfiguration"
	components    = "A06:2021 Vulnerable and Outdated Components"
	authn         = "A07:2021 Identification and Authentication Failures"
	injection     = "A03:2021 Injection"
)

var entries = map[string]Entry{
	"git-exposed":     {"CWE-527", misconfig, "Закройте доступ к /.git/ на веб-сервере и не публикуйте каталог репозитория. Все секреты из истории коммитов считайте раскрытыми и смените."},
	"env-exposed":     {"CWE-538", misconfig, "Уберите .env из каталога веб-сервера и запретите отдачу файлов, начинающихся с точки. Немедленно смените все ключи и пароли из этого файла."},
	"cors":            {"CWE-942", misconfig, "Разрешайте только конкретные доверенные Origin из списка. Не отражайте заголовок Origin и не сочетайте «*» с Allow-Credentials."},
	"dirlisting":      {"CWE-548", misconfig, "Отключите листинг каталогов (Options -Indexes в Apache, autoindex off в nginx) и удалите лишние файлы."},
	"http-methods":    {"CWE-650", misconfig, "Разрешите только нужные методы (обычно GET, POST, HEAD). Отключите TRACE; PUT и DELETE оставьте только за авторизацией."},
	"takeover":        {"CWE-350", misconfig, "Удалите CNAME-запись, указывающую на освобождённый ресурс, или снова займите этот ресурс на своём аккаунте."},
	"bucket-takeover": {"CWE-829", misconfig, "Создайте бакет с этим именем на своём аккаунте или удалите ссылку на него со всех страниц и из DNS."},
	"bucket-public":   {"CWE-732", accessControl, "Включите Block Public Access (S3) или uniform bucket-level access (GCS), отключите анонимный листинг и проверьте, что уже могло быть скачано."},
	"js-secret":       {"CWE-798", authn, "Отзовите и перевыпустите ключ, перенесите его на сервер. В браузер отдавайте только публичные ключи с ограничением по домену."},
	"cert-expired":    {"CWE-298", crypto, "Выпустите новый сертификат и настройте автоматическое продление (ACME/certbot)."},
	"cert-expiring":   {"CWE-298", crypto, "Продлите сертификат до истечения срока и настройте автоматическое продление (ACME/certbot)."},
	"weak-tls":        {"CWE-326", crypto, "Отключите TLS 1.0 и 1.1, оставьте TLS 1.2 и 1.3 с современными шифрами."},
	"spf-missing":     {"CWE-290", misconfig, "Опубликуйте TXT-запись SPF со списком разрешённых отправителей и завершите её на «-all» или «~all»."},
	"spf-weak":        {"CWE-290", misconfig, "Замените «+all» на «-all» (или «~all» на время перехода) и перечислите только реальные серверы отправки."},
	"dmarc-missing":   {"CWE-290", misconfig, "Добавьте TXT-запись _dmarc с политикой p=none и адресом для отчётов, затем перейдите на quarantine и reject."},
	"dmarc-none":      {"CWE-290", misconfig, "По отчётам DMARC убедитесь, что легитимная почта проходит проверку, и перейдите на p=quarantine, затем p=reject."},
	"dkim-weak":       {"CWE-326", crypto, "Выпустите ключ DKIM длиной не менее 2048 бит, опубликуйте его под новым селектором и удалите старый."},
	"mta-sts-missing": {"CWE-319", crypto, "Опубликуйте политику MTA-STS (запись _mta-sts и файл mta-sts.txt), сначала в режиме testing, затем enforce."},
	"caa-missing":     {"CWE-295", crypto, "Добавьте записи CAA, перечислив только центры сертификации, которыми вы пользуетесь."},
	"sourcemap":       {"CWE-540", misconfig, "Не публикуйте .map-файлы на боевом сервере или ограничьте к ним доступ; проверьте раскрытый код на секреты."},
	"axfr":            {"CWE-200", misconfig, "Разрешите перенос зоны (AXFR) только своим вторичным серверам имён, лучше с подписью TSIG."},
	"github":          {"CWE-540", authn, "Проверьте найденные файлы, смените раскрытые секреты и удалите их из истории репозитория."},
	"hibp":            {"CWE-521", authn, "Попросите владельца сменить пароль везде, где он использовался, и включите многофакторную аутентификацию."},
	"check":           {"CWE-200", misconfig, "Ограничьте доступ к ресурсу (авторизация, VPN, список IP) или удалите его с публичного сервера."},
	"nuclei":          {"", "", "Прочитайте описание шаблона nuclei, подтвердите проблему вручную и устраните причину."},
	"xss":             {"CWE-79", injection, "Экранируйте вывод по контексту (HTML, атрибут, JS) и включите Content-Security-Policy. Не вставляйте пользовательский ввод в страницу без кодирования."},
	"sqli":            {"CWE-89", injection, "Используйте параметризованные запросы (prepared statements) вместо склейки строк. Проверяйте тип данных и примените принцип наименьших привилегий для учётной записи БД."},
	"lfi":             {"CWE-22", accessControl, "Не передавайте пользовательский ввод в пути файлов. Проверяйте по белому списку, запрещайте «../» и приводите путь к каноническому виду внутри разрешённого каталога."},
	"open-redirect":   {"CWE-601", accessControl, "Не используйте пользовательский ввод как адрес перенаправления. Разрешайте только относительные пути или список доверенных доменов."},
	"ssti":            {"CWE-1336", injection, "Не подставляйте пользовательский ввод в шаблоны как код. Используйте логику-без-шаблона для данных и песочницу шаблонизатора."},
	"crlf":            {"CWE-113", injection, "Удаляйте символы CR и LF из значений, попадающих в заголовки ответа и cookie. Используйте API, которое само запрещает перевод строки в заголовках."},
	"cmdi":            {"CWE-78", injection, "Не передавайте пользовательский ввод в системную команду. Используйте API без оболочки (exec с массивом аргументов) и строгий белый список."},
	"cve":             {"CWE-1395", components, "Обновите компонент до версии, в которой уязвимость исправлена. Если обновить нельзя, ограничьте доступ к сервису и примените меры из бюллетеня производителя."},
}

// Kind is the stable kind of a finding id: "finding:spf-missing:x.com" →
// "spf-missing"; template/nuclei/js-secret findings keep their sub-kind
// ("check/adminer").
func Kind(id string) string {
	parts := strings.SplitN(strings.TrimPrefix(id, "finding:"), ":", 3)
	switch {
	case len(parts) >= 2 && (parts[0] == "check" || parts[0] == "nuclei" || parts[0] == "js-secret"):
		return parts[0] + "/" + parts[1]
	case parts[0] != "":
		return parts[0]
	}
	return "finding"
}

// Lookup returns the entry for a finding or CVE node id. Unknown kinds (a new
// source) give a zero Entry.
func Lookup(id string) Entry {
	if strings.HasPrefix(id, "cve:") {
		return entries["cve"]
	}
	base, _, _ := strings.Cut(Kind(id), "/")
	return entries[base]
}
