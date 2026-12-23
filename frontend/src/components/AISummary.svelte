<script lang="ts">
  import { tr } from "../lib/lang";
  import { app } from "../lib/state.svelte";
  import { AIPreviewGet, AISummarize, GetConfig, type AIPreview } from "../lib/api";
  import Icon from "./Icon.svelte";

  let enabled = $state(false);
  let preview = $state<AIPreview | null>(null);
  let text = $state("");
  let error = $state("");
  let busy = $state(false);
  let box = $state<HTMLDivElement>();
  let opener: HTMLElement | null = null;

  // Settings decide whether the card exists; a new scan makes the text stale.
  $effect(() => {
    if (!app.settings) GetConfig().then((c) => (enabled = !!c.ai_provider)).catch(() => {});
  });
  $effect(() => {
    app.graphTarget;
    text = error = "";
  });
  $effect(() => {
    if (preview) box?.querySelector<HTMLButtonElement>("button")?.focus();
  });

  const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

  async function ask() {
    opener = document.activeElement as HTMLElement | null;
    error = "";
    try {
      preview = await AIPreviewGet();
    } catch (e) {
      error = message(e);
    }
  }
  function close() {
    preview = null;
    opener?.focus?.();
  }
  async function send() {
    const p = preview;
    const target = app.graphTarget;
    if (!p) return;
    close();
    busy = true;
    try {
      const r = await AISummarize(p);
      if (target === app.graphTarget) text = r.text;
    } catch (e) {
      if (target === app.graphTarget) error = message(e);
    } finally {
      busy = false;
    }
  }
</script>

{#if enabled}
  <div class="card ai">
    <div class="ai-head">
      <h2>{tr("ИИ-резюме")}</h2>
      <button class="ghost" disabled={busy} onclick={ask}>{busy ? tr("Модель пишет…") : text ? tr("Обновить") : tr("Составить резюме")}</button>
    </div>
    <div aria-live="polite">
      {#if error}<p class="err">{error}</p>{/if}
      {#if text}
        <p class="ai-text">{text}</p>
        <p class="muted">{tr("Текст написан моделью по списку находок и может ошибаться — сверяйтесь с самими находками.")}</p>
      {/if}
    </div>
  </div>
{/if}

{#if preview}
  <div class="modal-bg" role="presentation" onclick={close}>
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="ai-title" tabindex="-1" bind:this={box}
      onclick={(e) => e.stopPropagation()} onkeydown={(e) => e.key === "Escape" && close()}>
      <h2 id="ai-title">{tr("Отправить этот текст модели?")}</h2>
      <dl class="kv">
        <dt>{tr("Куда")}</dt><dd><code>{preview.destination}</code></dd>
        <dt>{tr("Модель")}</dt><dd>{preview.model}</dd>
      </dl>
      <p class="hint">{tr("Хосты заменены псевдонимами; настоящие имена подставляются в ответ уже на вашем компьютере.")}</p>
      <pre class="ai-brief">{preview.brief}</pre>
      <div class="modal-actions">
        <button class="ghost" onclick={close}>{tr("Отмена")}</button>
        <button class="primary" onclick={send}><Icon name="right" /> {tr("Отправить")}</button>
      </div>
    </div>
  </div>
{/if}
