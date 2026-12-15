<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cubicOut } from 'svelte/easing';
	import { fly } from 'svelte/transition';
	import { page } from '$app/state';
	import { ArrowLeft, Globe, KeyRound, Monitor, Moon, Sun } from 'lucide-svelte';
	import { getLocale, setLocale, t } from '#lib/i18n.ts';
	import { getSession } from '#lib/session.svelte.ts';
	import { cycleTheme, getThemeMode } from '#lib/theme.svelte.ts';

	let {
		title,
		subtitle = '',
		framed = true,
		children
	}: { title: string; subtitle?: string; framed?: boolean; children: Snippet } = $props();

	const me = $derived(getSession());
	const mode = $derived(getThemeMode());
	const isDevice = $derived(page.url.pathname.startsWith('/device'));

	function toggleLocale(): void {
		setLocale(getLocale() === 'zh-CN' ? 'en' : 'zh-CN');
	}
</script>

<div
	class="relative flex min-h-dvh flex-col items-center justify-center overflow-x-clip bg-bg px-4 py-14 text-fg sm:px-6"
>
	<div
		class="auth-grid-bg pointer-events-none absolute inset-0 opacity-60 dark:opacity-35"
		aria-hidden="true"
	></div>
	<div
		class="pointer-events-none absolute inset-x-0 top-0 h-96 bg-radial from-link/10 via-transparent to-transparent"
		aria-hidden="true"
	></div>

	<div class="fixed top-4 right-4 z-30 flex items-center gap-1.5">
		<button
			class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border bg-surface/85 px-2.5 text-xs font-medium text-fg-2 backdrop-blur-md transition-colors hover:border-border-strong hover:text-fg"
			type="button"
			onclick={toggleLocale}
			aria-label={t('language')}
		>
			<Globe size={13} aria-hidden="true" />
			<span>{getLocale() === 'zh-CN' ? 'EN' : '中文'}</span>
		</button>

		<button
			class="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface/85 text-fg-2 backdrop-blur-md transition-colors hover:border-border-strong hover:text-fg"
			type="button"
			aria-label={t('site.theme.toggle')}
			onclick={cycleTheme}
		>
			{#if mode === 'light'}
				<Sun size={15} aria-hidden="true" />
			{:else if mode === 'dark'}
				<Moon size={15} aria-hidden="true" />
			{:else}
				<Monitor size={15} aria-hidden="true" />
			{/if}
		</button>
	</div>

	<div
		class="relative z-10 w-full max-w-[440px]"
		in:fly={{ y: 10, duration: 220, easing: cubicOut }}
	>
		<div class="mb-6 flex flex-col items-center text-center">
			<a
				href="/"
				class="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-surface text-fg shadow-sm transition-transform duration-150 hover:scale-105 hover:border-border-strong"
				aria-label={t('site.brand')}
			>
				<KeyRound size={20} strokeWidth={2} aria-hidden="true" />
			</a>
			<h1 class="text-2xl font-semibold tracking-tight text-fg">{title}</h1>
			{#if subtitle}
				<p class="mt-2 max-w-sm text-sm leading-relaxed text-fg-2">{subtitle}</p>
			{/if}
		</div>

		<div
			class={framed
				? 'rounded-xl border border-border bg-surface/95 p-6 shadow-2xl shadow-black/5 backdrop-blur-sm sm:p-7 dark:shadow-black/45'
				: ''}
		>
			{@render children()}
		</div>

		<nav
			class="mt-6 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-fg-3"
			aria-label={t('site.brand')}
		>
			<a class="inline-flex items-center gap-1 transition-colors hover:text-fg" href="/">
				<ArrowLeft size={12} aria-hidden="true" />
				<span>{t('common.back')}</span>
			</a>
			{#if me}
				<span class="text-border-strong" aria-hidden="true">·</span>
				<a class="transition-colors hover:text-fg" href="/account">{t('site.nav.account')}</a>
			{/if}
			{#if !isDevice}
				<span class="text-border-strong" aria-hidden="true">·</span>
				<a class="transition-colors hover:text-fg" href="/device">{t('site.nav.device')}</a>
			{/if}
			<span class="text-border-strong" aria-hidden="true">·</span>
			<a class="transition-colors hover:text-fg" href="/legal/terms">{t('legal.terms')}</a>
			<span class="text-border-strong" aria-hidden="true">·</span>
			<a class="transition-colors hover:text-fg" href="/legal/privacy">{t('legal.privacy')}</a>
			<span class="text-border-strong" aria-hidden="true">·</span>
			<a class="transition-colors hover:text-fg" href="/about">{t('site.nav.about')}</a>
		</nav>
	</div>
</div>
