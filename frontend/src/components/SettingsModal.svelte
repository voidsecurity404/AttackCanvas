<script lang="ts">
  import { tr } from "../lib/lang";
  import { GetConfig, SaveConfig, ChecksInfo, type ChecksList } from "../lib/api";
  import { app, errMsg } from "../lib/state.svelte";
  import type { config } from "../lib/models";

  let { open = $bindable(false) } = $props();
  let cfg = $state<(config.Config & Record<string, any>) | null>(null);
  // extra_scope is a list; edited as one entry per line.
  let scopeText = $state("");
  // request_headers is a list of "Name: value" lines (e.g. a session cookie).
  let headersText = $state("");
  // origin_ips is a host->IP map, edited as "host = IP" lines (CDN/WAF bypass).
  let originText = $state("");
  // fuzz_wordlist is a builtin name OR a path to the user's own file.
  const BUILTIN_LISTS = ["common", "raft-directories", "raft-files", "combo"];
  let listChoice = $state("common");
  let listPath = $state("");

  let checks = $state<ChecksList | null>(null);

  $effect(() => {
    if (open && !cfg) {
      ChecksInfo().then((c) => (checks = c)).catch(() => (checks = null));
      GetConfig()
        .then((c) => {
          cfg = c as any;
          scopeText = (c.extra_scope ?? []).join("\n");
          headersText = (c.request_headers ?? []).join("\n");
          originText = Object.entries(c.origin_ips ?? {}).map(([h, ip]) => `${h} = ${ip}`).join("\n");
          const wl = (c.fuzz_wordlist ?? "").trim() || "common";
          listChoice = BUILTIN_LISTS.includes(wl) ? wl : "custom";
          listPath = BUILTIN_LISTS.includes(wl) ? "" : wl;
        })
        .catch((e) => app.flash("❌ " + errMsg(e)));
    }
    if (!open) cfg = null;
  });

  async function save() {
    if (!cfg) return;
    cfg.extra_scope = scopeText.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    cfg.request_headers = headersText.split(/\n/).map((s) => s.trim()).filter(Boolean);
    cfg.origin_ips = {};
    for (const line of originText.split(/\n/)) {
      const s = line.trim();
      if (!s || s.startsWith("#")) continue;
      const parts = s.split(/\s*=\s*|\s+/);
      if (parts.length >= 2 && parts[0] && parts[1]) cfg.origin_ips[parts[0].toLowerCase()] = parts[1];
    }
    if (listChoice === "custom") {
      if (!listPath.trim()) {
        app.flash(tr("❌ Укажите путь к файлу своего словаря"));
        return;
      }
      cfg.fuzz_wordlist = listPath.trim();
    } else {
      cfg.fuzz_wordlist = listChoice;
    }
    // Empty number inputs arrive as null; the server treats 0 as "default".
    for (const k of ["max_concurrent", "scan_timeout_min", "rate_limit_per_host"]) {
      if (typeof cfg[k] !== "number" || !Number.isFinite(cfg[k])) cfg[k] = 0;
    }
    try {
      await SaveConfig(cfg);
      app.flash(tr("✅ Настройки сохранены"));
      open = false;
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }
</script>

<svelte:window onkeydown={(e) => open && e.key === "Escape" && (open = false)} />

{#if open && cfg}
  <div class="modal-bg" role="presentation" onclick={() => (open = false)}>
    <div class="modal" role="dialog" aria-modal="true" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
      <h2>{tr("Настройки")}</h2>
      <p class="hint">{tr("Сохранённые ключи показываются скрытыми (••••1234) — сервер никогда не отдаёт их целиком. Чтобы заменить ключ, очистите поле и введите новый; пустое поле удаляет ключ.")}</p>
      <label>{tr("Ключ API SecurityTrails")}
        <input type="password" bind:value={cfg.securitytrails_key} /></label>
      <label>{tr("Ключ API VirusTotal")}
        <input type="password" bind:value={cfg.virustotal_key} /></label>
      <label>{tr("Ключ API NVD (необязательно)")}
        <input type="password" bind:value={cfg.nvd_key} /></label>
      <label>{tr("Аргументы nmap")}
        <input type="text" bind:value={cfg.nmap_args} placeholder="-sV -T4 --top-ports 1000" /></label>
      <label>HTTP User-Agent
        <input type="text" bind:value={cfg.http_user_agent} placeholder="AttackCanvas/0.1 (+recon)" /></label>
      <label>{tr("Показываемые коды статуса")}
        <input type="text" bind:value={cfg.status_codes} placeholder="2xx,3xx,401,403,5xx" />
        <span class="hint">{tr("Например: 200,301,403 или 2xx,3xx,5xx · пусто = все")}</span></label>
      <label>{tr("Параллельность (1–256)")}
        <input type="number" min="1" max="256" bind:value={cfg.max_concurrent} /></label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.fuzz_enabled} />
        {tr("Фаззинг путей (перебор путей на живых веб-хостах)")}
      </label>
      {#if cfg.fuzz_enabled}
        <label class="row">
          <input type="checkbox" bind:checked={cfg.fuzz_recursion} />
          {tr("Рекурсивный фаззинг (искать и внутри найденных каталогов)")}
        </label>
        {#if cfg.fuzz_recursion}
          <label>{tr("Глубина рекурсии (1–4)")}
            <input type="number" min="1" max="4" bind:value={cfg.fuzz_recursion_depth} /></label>
        {/if}
      {/if}
      <label class="row">
        <input type="checkbox" bind:checked={cfg.crawl} />
        {tr("Обход сайта (переход по ссылкам для поиска страниц и параметров)")}
      </label>
      {#if cfg.crawl}
        <label>{tr("Глубина обхода (1–5)")}
          <input type="number" min="1" max="5" bind:value={cfg.crawl_depth} /></label>
        <label>{tr("Предел страниц обхода")}
          <input type="number" min="10" max="5000" bind:value={cfg.crawl_max_urls} /></label>
      {/if}
      <label class="row">
        <input type="checkbox" bind:checked={cfg.subdomain_bruteforce} />
        {tr("Перебор поддоменов (DNS, 5000 имён)")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.subdomain_permutations} />
        {tr("Перестановки найденных поддоменов (api → api-dev, dev.api, api2)")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.zone_transfer} />
        {tr("Проверка переноса зоны (AXFR)")}
      </label>
      <label>{tr("Словарь для фаззинга (SecLists)")}
        <select bind:value={listChoice}>
          <option value="common">{tr("common (~4,7 тыс., быстро)")}</option>
          <option value="raft-directories">{tr("raft-directories (~30 тыс.)")}</option>
          <option value="raft-files">{tr("raft-files (~17 тыс.)")}</option>
          <option value="combo">{tr("combo (папки + файлы)")}</option>
          <option value="custom">{tr("Свой файл…")}</option>
        </select>
      </label>
      {#if listChoice === "custom"}
        <label>{tr("Файл словаря (полный путь)")}
          <input type="text" bind:value={listPath} placeholder="/home/user/wordlists/my.txt" />
          <span class="hint">{tr("По одному пути в строке; строка с # — комментарий. Если файл не читается, используется «common».")}</span></label>
      {/if}

      <h3 class="settings-group">{tr("Безопасность / область")}</h3>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.scope_strict} />
        {tr("Защита области — активное сканирование только домена/IP цели (рекомендуется)")}
      </label>
      <label>{tr("Дополнительная область (по одному домену или CIDR в строке)")}
        <textarea rows="3" bind:value={scopeText} placeholder={"partner.org\n10.0.0.0/8"}></textarea>
        <span class="hint">{tr("Добавляйте только домены/сети, на которые есть письменное разрешение, — они тоже будут сканироваться активно.")}</span></label>
      <label>{tr("Origin IP — обход CDN/WAF (напр. Cloudflare): по одному «хост = IP» в строке")}
        <textarea rows="2" bind:value={originText} placeholder={"example.com = 203.0.113.10"}></textarea>
        <span class="hint">{tr("Трафик к хосту идёт прямо на этот IP, а заголовок Host и TLS SNI остаются прежними — так авторизованное сканирование минует Cloudflare и доходит до настоящего сервера. Только для целей с разрешением; доступный напрямую origin — уже находка.")}</span></label>
      <label>{tr("Лимит времени сканирования (мин., 0 = без ограничения)")}
        <input type="number" bind:value={cfg.scan_timeout_min} /></label>
      <label>{tr("Ограничение скорости запросов (в сек. на хост, 0 = по умолчанию)")}
        <input type="number" bind:value={cfg.rate_limit_per_host} /></label>

      <h3 class="settings-group">{tr("ИИ-резюме (необязательно)")}</h3>
      <label>{tr("Модель для резюме")}
        <select bind:value={cfg.ai_provider}>
          <option value="">{tr("Выключено")}</option>
          <option value="local">{tr("Локальная (Ollama) — данные не покидают вашу сеть")}</option>
          <option value="claude">{tr("Claude — данные отправляются в Anthropic")}</option>
        </select>
        <span class="hint">{tr("Перед каждой отправкой вы увидите точный текст запроса. Имена хостов, доказательства и заметки в него не входят.")}</span></label>
      {#if cfg.ai_provider === "claude"}
        <label>{tr("Ключ API Claude (пусто = из окружения)")}
          <input type="password" bind:value={cfg.ai_key} /></label>
      {/if}
      {#if cfg.ai_provider === "local"}
        <label>{tr("Адрес Ollama")}
          <input type="text" bind:value={cfg.ai_local_url} placeholder="http://127.0.0.1:11434" /></label>
      {/if}
      {#if cfg.ai_provider}
        <label>{tr("Имя модели")}
          <input type="text" bind:value={cfg.ai_model} placeholder={cfg.ai_provider === "claude" ? "claude-opus-5-6" : "llama3.2"} /></label>
      {/if}

      <h3 class="settings-group">{tr("Дополнительные источники (ключи API)")}</h3>
      <label>{tr("Ключ API Shodan")}
        <input type="password" bind:value={cfg.shodan_key} /></label>
      <label>Censys API ID
        <input type="password" bind:value={cfg.censys_id} /></label>
      <label>{tr("Секрет Censys")}
        <input type="password" bind:value={cfg.censys_secret} /></label>
      <label>{tr("Ключ API HaveIBeenPwned")}
        <input type="password" bind:value={cfg.hibp_key} /></label>
      <label>{tr("Токен GitHub (поиск по коду)")}
        <input type="password" bind:value={cfg.github_token} /></label>
      <label>{tr("Ключ API urlscan.io (необязательно — без ключа ниже лимит)")}
        <input type="password" bind:value={cfg.urlscan_key} /></label>
      <label>{tr("Ключ API AlienVault OTX (бесплатный, otx.alienvault.com → Settings → API Key)")}
        <input type="password" bind:value={cfg.otx_key} />
        <span class="hint">{tr("Без ключа OTX отвечает «Authentication required» — источник пассивного DNS пропускается.")}</span></label>
      <label>{tr("Прокси Burp / ZAP (для «Экспорт → Отправить в Burp / ZAP»)")}
        <input type="text" placeholder="http://127.0.0.1:8080" bind:value={cfg.proxy_url} /></label>

      <h3 class="settings-group">{tr("Встроенные возможности (ничего устанавливать не нужно)")}</h3>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.builtin_checks} />
        {tr("Встроенные проверки по шаблонам (открытые панели/файлы/конфиги — внутри программы)")}
      </label>
      {#if checks}
        <p class="hint">
          {tr("Шаблонов:")} {checks.templates.length}{tr(", из них своих:")} {checks.templates.filter((t) => t.custom).length}{tr(". Свои шаблоны (*.json) кладите в")} <code>{checks.userDir}</code> {tr("— подхватываются при следующем сканировании, пересборка не нужна.")}
          {#each checks.problems as p}<br />{p}{/each}
        </p>
      {/if}
      <label class="row">
        <input type="checkbox" bind:checked={cfg.screenshots} />
        {tr("Скриншоты живых веб-хостов (через установленный Firefox или Chromium)")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.favicon_hash} />
        {tr("Хэш favicon (mmh3 в стиле Shodan)")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.jarm} />
        {tr("JARM — отпечаток TLS-сервера (10 рукопожатий на порт)")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.bucket_checks} />
        {tr("Облачные бакеты (S3 / GCS / Azure): ссылки из JS/DNS + перебор имён организации")}
      </label>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.vuln_scan} />
        {tr("Проверка уязвимостей параметров и форм (SQLi, XSS, LFI, редирект, SSTI, CRLF, команды ОС — только при согласии)")}
      </label>
      <label>{tr("Заголовки запросов (по одному в строке, напр. Cookie: session=… — для сканирования за авторизацией)")}
        <textarea rows="2" bind:value={headersText} placeholder="Cookie: PHPSESSID=…; security=low"></textarea></label>

      <label>{tr("Автоматический вход — URL формы логина (необязательно; оставьте пустым, чтобы не входить)")}
        <input type="text" bind:value={cfg.login_url} placeholder="http://site/login" /></label>
      {#if cfg.login_url}
        <label>{tr("Логин / имя пользователя")}
          <input type="text" bind:value={cfg.login_username} /></label>
        <label>{tr("Пароль")}
          <input type="password" bind:value={cfg.login_password} /></label>
        <label>{tr("Имя поля логина (необязательно, определяется автоматически)")}
          <input type="text" bind:value={cfg.login_user_field} placeholder="username" /></label>
        <label>{tr("Имя поля пароля (необязательно, определяется автоматически)")}
          <input type="text" bind:value={cfg.login_pass_field} placeholder="password" /></label>
        <label>{tr("Второй аккаунт — логин (необязательно; для проверки IDOR между пользователями)")}
          <input type="text" bind:value={cfg.login_username2} /></label>
        {#if cfg.login_username2}
          <label>{tr("Второй аккаунт — пароль")}
            <input type="password" bind:value={cfg.login_password2} /></label>
        {/if}
      {/if}

      <h3 class="settings-group">{tr("Внешняя программа (необязательно)")}</h3>
      <label class="row">
        <input type="checkbox" bind:checked={cfg.nuclei} />
        {tr("Nuclei (если установлен в системе — дополнительные шаблоны)")}
      </label>

      <h3 class="settings-group">{tr("Уведомления (мониторинг)")}</h3>
      <label>{tr("Токен Telegram-бота")}
        <input type="password" bind:value={cfg.telegram_token} /></label>
      <label>{tr("ID чата Telegram")}
        <input type="text" bind:value={cfg.telegram_chat_id} />
        <span class="hint">{tr("Создайте бота (@BotFather), затем узнайте ID чата (@userinfobot).")}</span></label>
      <label>{tr("URL вебхука (необязательно)")}
        <input type="text" bind:value={cfg.webhook_url} placeholder="https://…" /></label>

      <div class="modal-actions">
        <button class="ghost" onclick={() => (open = false)}>{tr("Отмена")}</button>
        <button class="primary" onclick={save}>{tr("Сохранить")}</button>
      </div>
    </div>
  </div>
{/if}
