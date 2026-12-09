<script lang="ts">
	import type { Snippet } from 'svelte';
	import Modal from '#lib/components/admin/Modal.svelte';
	import { t } from '#lib/i18n.ts';

	let {
		open = $bindable(false),
		title,
		description = '',
		confirmLabel = '',
		danger = false,
		busy = false,
		confirmDisabled = false,
		extra,
		onConfirm
	}: {
		open?: boolean;
		title: string;
		description?: string;
		confirmLabel?: string;
		danger?: boolean;
		busy?: boolean;
		confirmDisabled?: boolean;
		extra?: Snippet;
		onConfirm: () => Promise<void> | void;
	} = $props();
</script>

<Modal bind:open {title} {description}>
	{#if extra}
		<div class="mb-4">
			{@render extra()}
		</div>
	{/if}
	<div class="flex items-center justify-end gap-2">
		<button type="button" class="btn-secondary compact" disabled={busy} onclick={() => (open = false)}>
			{t('common.cancel')}
		</button>
		<button
			type="button"
			class="{danger ? 'btn-danger' : 'btn-primary'} compact"
			disabled={busy || confirmDisabled}
			onclick={onConfirm}
		>
			{busy ? t('common.submitting') : confirmLabel || t('common.confirm')}
		</button>
	</div>
</Modal>
