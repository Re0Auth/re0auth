<script lang="ts">
	import { Check, Copy } from 'lucide-svelte';
	import { t } from '#lib/i18n.ts';

	let {
		value,
		compact = true
	}: {
		value: string;
		compact?: boolean;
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
