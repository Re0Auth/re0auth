<script lang="ts">
	import { X } from 'lucide-svelte';
	import type { Snippet } from 'svelte';
	import { t } from '#lib/i18n.ts';

	let {
		open = $bindable(false),
		title,
		description,
		children
	}: {
		open?: boolean;
		title: string;
		description?: string;
		children: Snippet;
	} = $props();

	let element = $state<HTMLDialogElement | null>(null);

	$effect(() => {
		const dialog = element;
		if (!dialog) return;
		if (open && !dialog.open) dialog.showModal();
		if (!open && dialog.open) dialog.close();
	});

	function close(): void {
		open = false;
	}
</script>

<dialog
	bind:this={element}
	oncancel={(event) => {
		event.preventDefault();
		close();
	}}
	onclick={(event) => {
		if (event.target === element) close();
	}}
	class="m-auto w-full max-w-lg rounded-xl border border-border bg-surface p-0 text-fg shadow-2xl backdrop:bg-black/50 backdrop:backdrop-blur-[1px]"
>
	<div class="max-h-[85vh] overflow-y-auto p-6">
		<div class="flex items-start justify-between gap-4">
			<div class="min-w-0">
				<h2 class="text-base font-semibold tracking-tight text-fg">{title}</h2>
				{#if description}
					<p class="mt-1 text-sm text-fg-2">{description}</p>
				{/if}
			</div>
			<button
				type="button"
				class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-fg-3 transition-colors hover:bg-hover hover:text-fg"
				aria-label={t('common.close')}
				onclick={close}
			>
				<X size={16} />
			</button>
		</div>
		<div class="mt-5">
			{@render children()}
		</div>
	</div>
</dialog>
