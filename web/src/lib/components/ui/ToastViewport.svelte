<script lang="ts">
	import { flip } from 'svelte/animate';
	import { cubicIn, quintOut } from 'svelte/easing';
	import type { TransitionConfig } from 'svelte/transition';
	import { AlertCircle, CheckCircle2, Info, X } from 'lucide-svelte';
	import { dismissToast, getToasts } from '#lib/toast.svelte.ts';

	const items = $derived(getToasts());

	function prefersReducedMotion(): boolean {
		return (
			typeof window !== 'undefined' &&
			window.matchMedia('(prefers-reduced-motion: reduce)').matches
		);
	}

	function toastIn(_node: Element): TransitionConfig {
		const reduce = prefersReducedMotion();
		return {
			duration: reduce ? 120 : 340,
			easing: quintOut,
			css: (t, u) =>
				reduce
					? `opacity: ${t};`
					: `opacity: ${t}; transform: translate3d(${u * 40}px, ${u * -8}px, 0) scale(${0.94 + t * 0.06});`
		};
	}

	function toastOut(_node: Element): TransitionConfig {
		const reduce = prefersReducedMotion();
		return {
			duration: reduce ? 100 : 240,
			easing: cubicIn,
			css: (t, u) =>
				reduce
					? `opacity: ${t};`
					: `opacity: ${t}; transform: translate3d(${u * 44}px, ${u * -6}px, 0) scale(${0.94 + t * 0.06});`
		};
	}
</script>

<div
	class="pointer-events-none fixed top-[4.25rem] right-4 left-4 z-50 flex flex-col gap-2 sm:left-auto sm:right-5 sm:w-full sm:max-w-sm"
	aria-live="polite"
>
	{#each items as item (item.id)}
		<div
			animate:flip={{ duration: 240, easing: quintOut }}
			in:toastIn
			out:toastOut
			class="pointer-events-auto flex items-start gap-2.5 rounded-xl border border-border bg-surface/95 p-3.5 text-sm shadow-lg backdrop-blur-md"
		>
			{#if item.kind === 'success'}
				<CheckCircle2 size={17} class="mt-0.5 shrink-0 text-success" aria-hidden="true" />
			{:else if item.kind === 'error'}
				<AlertCircle size={17} class="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
			{:else}
				<Info size={17} class="mt-0.5 shrink-0 text-link" aria-hidden="true" />
			{/if}
			<p class="min-w-0 flex-1 leading-snug text-fg max-sm:wrap-anywhere">{item.message}</p>
			<button
				type="button"
				class="-m-2 inline-flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-md text-fg-3 transition-colors hover:bg-hover hover:text-fg sm:m-0 sm:size-5"
				aria-label="Dismiss"
				onclick={() => dismissToast(item.id)}
			>
				<X size={14} />
			</button>
		</div>
	{/each}
</div>
