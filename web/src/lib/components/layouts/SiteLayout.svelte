<script lang="ts">
	import type { Snippet } from 'svelte';
	import SiteFooter from './SiteFooter.svelte';
	import SiteHeader from './SiteHeader.svelte';

	let {
		width = 'default',
		children
	}: { width?: 'narrow' | 'default' | 'wide'; children: Snippet } = $props();

	const container = $derived.by(() => {
		if (width === 'narrow') return 'max-w-4xl py-10 sm:py-12';
		if (width === 'wide') return 'max-w-[1440px] py-6 sm:py-8';
		return 'max-w-6xl py-8 sm:py-12';
	});

	const chromeWidth = $derived<'default' | 'wide'>(width === 'wide' ? 'wide' : 'default');
</script>

<div class="flex min-h-dvh flex-col bg-bg text-fg">
	<SiteHeader width={chromeWidth} />
	<main class="flex-1">
		<div class="mx-auto {container} px-4 sm:px-6 lg:px-8">
			{@render children()}
		</div>
	</main>
	<SiteFooter width={chromeWidth} />
</div>
