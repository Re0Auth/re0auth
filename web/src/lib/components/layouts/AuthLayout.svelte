<script lang="ts">
	import { Globe, KeyRound } from 'lucide-svelte';
	import type { Snippet } from 'svelte';
	import { getLocale, setLocale, t } from '#lib/i18n.ts';

	let {
		title,
		subtitle = '',
		children
	}: { title: string; subtitle?: string; children: Snippet } = $props();
</script>

<div class="flex min-h-dvh flex-col justify-between bg-bg px-4 py-6 sm:px-6">
	<div class="mx-auto flex w-full max-w-md items-center justify-between pt-2">
		<a href="/" class="flex items-center gap-2 text-sm font-semibold tracking-tight text-fg">
			<span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-primary-fg">
				<KeyRound size={13} strokeWidth={2.2} aria-hidden="true" />
			</span>
			<span>{t('site.brand')}</span>
		</a>
		<button
			type="button"
			class="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 text-xs font-medium text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
			onclick={() => setLocale(getLocale() === 'zh-CN' ? 'en' : 'zh-CN')}
		>
			<Globe size={13} aria-hidden="true" />
			<span>{getLocale() === 'zh-CN' ? 'EN' : '中文'}</span>
		</button>
	</div>

	<main class="mx-auto my-8 w-full max-w-md">
		<div class="surface-card p-6 sm:p-8">
			<h1 class="text-xl font-semibold tracking-tight text-fg">{title}</h1>
			{#if subtitle}
				<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{subtitle}</p>
			{/if}
			<div class="mt-6">
				{@render children()}
			</div>
		</div>
	</main>

	<footer class="mx-auto flex w-full max-w-md items-center justify-between pb-2 text-xs text-fg-3">
		<span>{t('site.brand')}</span>
		<div class="flex items-center gap-4">
			<a href="/about" class="hover:text-fg">{t('site.nav.about')}</a>
			<a href="/device" class="hover:text-fg">{t('site.nav.device')}</a>
		</div>
	</footer>
</div>
