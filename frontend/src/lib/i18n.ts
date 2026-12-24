import { tr } from "./lang";
// Russian names for identifiers that come from the server (scan stages, node
// types, severities). The server keeps stable English keys; the UI shows these.

const STAGES: Record<string, string> = {
  Discovery: tr("Обнаружение"),
  Resolve: tr("Разрешение имён"),
  Probe: tr("Зондирование"),
  Web: tr("Веб-порты"),
  Enrich: tr("Обогащение"),
  Post: tr("Анализ"),
  Done: tr("Готово"),
};

/** Display name of a scan stage ("Discovery" → "Обнаружение"). */
export function stageName(stage: string | undefined | null): string {
  if (!stage) return "";
  return STAGES[stage] ?? stage;
}

const TYPES: Record<string, string> = {
  ip: "IP",
  domain: tr("домен"),
  subdomain: tr("поддомен"),
  external: tr("внешний хост"),
  port: tr("порт"),
  service: tr("сервис"),
  technology: tr("технология"),
  certificate: tr("сертификат"),
  asn: "ASN",
  whois_org: tr("организация"),
  url: "URL",
  email: "email",
  cve: "CVE",
  finding: tr("находка"),
  param: tr("параметр"),
  bucket: tr("бакет"),
};

/** Display name of a node type ("subdomain" → "поддомен"). */
export function typeName(t: string | undefined | null): string {
  if (!t) return "";
  return TYPES[t] ?? t;
}

const SEVERITIES: Record<string, string> = {
  critical: tr("критическая"),
  high: tr("высокая"),
  medium: tr("средняя"),
  low: tr("низкая"),
  info: tr("инфо"),
  none: tr("нет"),
  unknown: tr("неизвестна"),
};

/** Display name of a severity ("HIGH" → "высокая"). */
export function severityName(s: unknown): string {
  const k = String(s ?? "").toLowerCase();
  return SEVERITIES[k] ?? String(s ?? "");
}

const RELATIONS: Record<string, string> = {
  subdomain: tr("поддомен"), resolves_to: tr("указывает на"), has_port: tr("порт"), runs_service: tr("сервис"),
  has_cve: "CVE", has_technology: tr("технология"), finding: tr("находка"), http: tr("страница"), path: tr("путь"),
  issued_cert: tr("сертификат"), belongs_to_asn: "ASN", registrar: tr("регистратор"), mentions: tr("упоминание"),
  param: tr("параметр"), script: tr("скрипт"), ns: "NS", mx: "MX", cname: "CNAME", ptr: "PTR", san: "SAN", url: "URL",
  hosts: tr("размещает"), github_mention: tr("упоминание на GitHub"), passive_dns: tr("пассивный DNS"),
  archived: tr("из архива"), references: tr("ссылается на"), endpoint: tr("эндпоинт"),
  robots: tr("из robots.txt"), sitemap: tr("из sitemap"), link: tr("ссылка"),
};
/** Display name of an edge ("has_port" → "порт"); unknown ones as they are. */
export const relName = (r: string) => RELATIONS[r] ?? r;

/** Workflow status of a finding. */
export const STATUS_NAME: Record<string, string> = {
  new: tr("Новая"),
  confirmed: tr("Подтверждена"),
  fixed: tr("Исправлена"),
  accepted: tr("Риск принят"),
  reopened: tr("Появилась снова"),
  fp: tr("Ложное"),
};
