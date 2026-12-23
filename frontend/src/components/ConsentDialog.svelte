<script lang="ts">
  import { tr } from "../lib/lang";
  import { onMount } from "svelte";
  import { GetConfig } from "../lib/api";
  import type { Profile } from "../lib/api";
  import Icon from "./Icon.svelte";

  let { target, profile, onconfirm, oncancel }: { target: string; profile: Profile; onconfirm: () => void; oncancel: () => void } = $props();

  let agreed = $state(false);
  let extra = $state<string[]>([]);
  let box: HTMLDivElement;

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    box?.querySelector<HTMLInputElement>("input")?.focus();
    GetConfig().then((c) => (extra = c.extra_scope ?? [])).catch(() => {});
    return () => before?.focus?.();
  });

  const ACTIONS = $derived([
    tr("Сканирование портов и определение версий сервисов"),
    tr("HTTP-запросы к сайтам, проверка типовых ошибок конфигурации"),
    ...(profile === "quick" ? [] : [tr("Перебор путей и имён по словарям (если включён в настройках)")]),
  ]);
</script>

<div class="modal-bg" role="presentation" onclick={oncancel}>
  <div class="modal consent-modal" role="dialog" aria-modal="true" aria-labelledby="consent-title" tabindex="-1" bind:this={box}
    onclick={(e) => e.stopPropagation()} onkeydown={(e) => e.key === "Escape" && oncancel()}>
    <h2 id="consent-title"><Icon name="warn" size={20} /> {tr("Активное сканирование")}</h2>
    <p>{tr("К цели будут отправлены запросы, которые она увидит в своих журналах.")}</p>
    <dl class="kv">
      <dt>{tr("Цель")}</dt><dd><b>{target}</b></dd>
      <dt>{tr("В scope")}</dt>
      <dd>
        {target} {tr("и её поддомены")}
        {#each extra as s}<br /><code>{s}</code>{/each}
      </dd>
      <dt>{tr("Что будет сделано")}</dt>
      <dd><ul>{#each ACTIONS as a}<li>{a}</li>{/each}</ul></dd>
    </dl>
    <label class="row agree"><input type="checkbox" bind:checked={agreed} /> {tr("Это моя цель, или у меня есть письменное разрешение владельца")}</label>
    <div class="modal-actions">
      <button class="ghost" onclick={oncancel}>{tr("Отмена")}</button>
      <button class="primary" disabled={!agreed} onclick={onconfirm}>{tr("Начать активное сканирование")}</button>
    </div>
  </div>
</div>
