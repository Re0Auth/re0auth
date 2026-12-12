<script lang="ts">
	import { Check, Copy } from 'lucide-svelte';
	import { t } from '#lib/i18n.ts';

	let {
		value,
		compact = true,
		iconOnly = false
	}: {
		value: string;
		compact?: boolean;
		iconOnly?: boolean;
	} = $props();

	let copied = $state(false);

	async function copyText(): Promise<void> {
		try {
			await navigator.clipboard.writeText(value);
			copied = true;
			window.setTimeout(() => {
				copied = false;
			}, 1800);
		} catch {
			// Ignore clipboard failures in restricted frames.
		}
	}
</script>

{#if iconOnly}
	<button
		type="button"
		class="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-fg-3 transition-colors hover:bg-hover hover:text-fg"
		title={copied ? t('common.copied') : t('common.copy')}
		aria-label={copied ? t('common.copied') : t('common.copy')}
		onclick={copyText}
	>
		{#if copied}
			<Check size={12} class="text-success" aria-hidden="true" />
		{:else}
			<Copy size={12} aria-hidden="true" />
		{/if}
	</button>
{:else}
	<button
		type="button"
		class="btn-secondary {compact ? 'compact' : ''}"
		onclick={copyText}
	>
		{#if copied}
			<Check size={14} class="text-success" aria-hidden="true" />
			<span>{t('common.copied')}</span>
		{:else}
			<Copy size={14} aria-hidden="true" />
			<span>{t('common.copy')}</span>
		{/if}
	</button>
{/if}
