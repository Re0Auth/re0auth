<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import SiteLayout from './SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';

	let { children }: { children: Snippet } = $props();

	const path = $derived(page.url.pathname);
</script>

<SiteLayout width="narrow">
	<div class="space-y-6">
		<nav class="flex flex-wrap items-center gap-2 text-sm" aria-label={t('legal.navigation')}>
			<a
				href="/legal/terms"
				aria-current={path === '/legal/terms' ? 'page' : undefined}
				class="rounded-lg border px-3 py-1.5 transition-colors {path === '/legal/terms'
					? 'border-border-strong bg-surface font-medium text-fg'
					: 'border-border bg-bg text-fg-2 hover:border-border-strong hover:text-fg'}"
			>
				{t('legal.terms')}
			</a>
			<a
				href="/legal/privacy"
				aria-current={path === '/legal/privacy' ? 'page' : undefined}
				class="rounded-lg border px-3 py-1.5 transition-colors {path === '/legal/privacy'
					? 'border-border-strong bg-surface font-medium text-fg'
					: 'border-border bg-bg text-fg-2 hover:border-border-strong hover:text-fg'}"
			>
				{t('legal.privacy')}
			</a>
		</nav>

		<article class="prose">
			{@render children()}
		</article>
	</div>
</SiteLayout>
