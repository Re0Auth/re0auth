<script lang="ts">
	import type { Snippet } from 'svelte';
	import SiteFooter from './SiteFooter.svelte';
	import SiteHeader from './SiteHeader.svelte';

	let {
		title,
		subtitle = '',
		children
	}: { title: string; subtitle?: string; children: Snippet } = $props();
</script>

<div class="flex min-h-dvh flex-col bg-bg text-fg">
	<SiteHeader />

	<main
		class="relative flex flex-1 items-center justify-center overflow-hidden px-4 py-12 sm:px-6 lg:px-8"
	>
		<div
			class="pointer-events-none absolute inset-x-0 top-0 h-72 bg-radial from-link/8 via-transparent to-transparent"
			aria-hidden="true"
		></div>

		<div class="relative w-full max-w-[480px]">
			<div
				class="surface-card p-6 shadow-lg shadow-black/5 sm:p-8 dark:shadow-black/35"
			>
				<h1 class="text-xl font-semibold tracking-tight text-fg">{title}</h1>
				{#if subtitle}
					<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{subtitle}</p>
				{/if}
				<div class="mt-6">
					{@render children()}
				</div>
			</div>
		</div>
	</main>

	<SiteFooter />
</div>
