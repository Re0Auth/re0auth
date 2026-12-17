<script lang="ts">
	import { flip } from 'svelte/animate';
	import { cubicOut } from 'svelte/easing';
	import { fade, fly } from 'svelte/transition';
	import { AlertCircle, CheckCircle2, Info, X } from 'lucide-svelte';
	import { dismissToast, getToasts } from '#lib/toast.svelte.ts';

	const items = $derived(getToasts());
</script>

{#if items.length > 0}
	<div
		class="pointer-events-none fixed right-4 bottom-4 z-50 flex w-full max-w-sm flex-col gap-2"
		aria-live="polite"
	>
		{#each items as item (item.id)}
			<div
				animate:flip={{ duration: 200 }}
				in:fly={{ x: 24, duration: 200, easing: cubicOut }}
				out:fade={{ duration: 140 }}
				class="pointer-events-auto flex items-start gap-2.5 rounded-xl border border-border bg-surface p-3.5 text-sm shadow-lg"
			>
				{#if item.kind === 'success'}
					<CheckCircle2 size={17} class="mt-0.5 shrink-0 text-success" aria-hidden="true" />
				{:else if item.kind === 'error'}
					<AlertCircle size={17} class="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
				{:else}
					<Info size={17} class="mt-0.5 shrink-0 text-link" aria-hidden="true" />
				{/if}
				<p class="min-w-0 flex-1 leading-snug text-fg">{item.message}</p>
				<button
					type="button"
					class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-fg-3 transition-colors hover:bg-hover hover:text-fg"
					aria-label="Dismiss"
					onclick={() => dismissToast(item.id)}
				>
					<X size={14} />
				</button>
			</div>
		{/each}
	</div>
{/if}
