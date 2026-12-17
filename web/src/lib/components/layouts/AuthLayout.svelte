<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cubicOut } from 'svelte/easing';
	import { fly } from 'svelte/transition';
	import { page } from '$app/state';
	import { ArrowLeft, Globe, KeyRound } from 'lucide-svelte';
	import ThemeToggle from '#lib/components/ui/ThemeToggle.svelte';
	import { getLocale, setLocale, t } from '#lib/i18n.ts';
	import { motionSafe } from '#lib/motion.ts';
	import { getSession } from '#lib/session.svelte.ts';

	let {
		title,
		subtitle = '',
		framed = true,
		layout = 'stacked',
		showLogo = true,
		transitionKey = 'default',
		left,
		children
	}: {
		title: string;
		subtitle?: string;
		framed?: boolean;
		layout?: 'stacked' | 'split';
		showLogo?: boolean;
		transitionKey?: string;
		left?: Snippet;
		children: Snippet;
	} = $props();

	const me = $derived(getSession());
	const isDevice = $derived(page.url.pathname.startsWith('/device'));
	const isSplit = $derived(layout === 'split');

	function toggleLocale(): void {
		setLocale(getLocale() === 'zh-CN' ? 'en' : 'zh-CN');
	}
</script>

<div
	class="relative flex min-h-dvh flex-col items-center overflow-x-clip bg-bg px-4 text-fg sm:px-6 {isSplit
		? 'justify-between pt-8 pb-4 sm:pb-8'
		: 'justify-center pt-18 pb-6 sm:py-14'}"
>
	<div
		class="auth-grid-bg pointer-events-none absolute inset-0 opacity-60 dark:opacity-35"
		aria-hidden="true"
	></div>
	<div
		class="pointer-events-none absolute inset-x-0 top-0 h-96 bg-radial from-link/10 via-transparent to-transparent"
		aria-hidden="true"
	></div>

	<div class="absolute top-4 right-4 z-30 flex items-center gap-1.5 sm:fixed">
		<button
			class="inline-flex h-10 items-center gap-1.5 rounded-lg border border-border bg-surface/85 px-2.5 text-xs font-medium text-fg-2 backdrop-blur-md transition-colors hover:border-border-strong hover:text-fg sm:h-8"
			type="button"
			onclick={toggleLocale}
			aria-label={t('language')}
		>
			<Globe size={13} aria-hidden="true" />
			<span>{getLocale() === 'zh-CN' ? 'EN' : '中文'}</span>
		</button>

		<ThemeToggle class="bg-surface/85 backdrop-blur-md" />
	</div>

	{#if isSplit}
		<div class="h-8 shrink-0 lg:h-6" aria-hidden="true"></div>
	{/if}

	<div
		class="relative z-10 flex w-full flex-col items-center {isSplit
			? 'my-auto py-5 sm:-translate-y-3 sm:py-8 lg:-translate-y-4'
			: ''}"
	>
		<div class="auth-content grid w-full items-center justify-items-center max-lg:grid-cols-1 max-lg:wrap-anywhere max-lg:[&_a]:max-w-full">
			{#key transitionKey}
				<div
					class="col-start-1 row-start-1 w-full {isSplit
						? left
							? 'max-w-[460px] lg:grid lg:max-w-[900px] lg:grid-cols-[minmax(0,360px)_minmax(0,440px)] lg:items-center lg:justify-center'
							: 'max-w-[440px] lg:grid lg:max-w-[840px] lg:grid-cols-[minmax(0,336px)_minmax(0,400px)] lg:items-center lg:justify-center'
						: 'max-w-[440px]'}"
					in:fly={motionSafe({
						x: isSplit ? 28 : 0,
						y: isSplit ? 0 : 10,
						duration: 360,
						delay: 80,
						easing: cubicOut
					})}
					out:fly={motionSafe({
						x: isSplit ? -28 : 0,
						y: isSplit ? 0 : -6,
						duration: 200,
						easing: cubicOut
					})}
				>
					<div
						class="mb-6 flex flex-col {left
							? 'items-stretch text-left'
							: 'items-center text-center'} {isSplit
							? 'lg:mb-0 lg:items-start lg:pr-11 lg:text-left'
							: ''}"
					>
						{#if left}
							{@render left()}
						{:else}
							{#if showLogo}
								<a
									href="/"
									class="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-border bg-surface text-fg shadow-sm transition-transform duration-150 hover:scale-105 hover:border-border-strong {isSplit
										? 'lg:mb-3.5 lg:h-10 lg:w-10'
										: ''}"
									aria-label={t('site.brand')}
								>
									<KeyRound size={isSplit ? 18 : 20} strokeWidth={2} aria-hidden="true" />
								</a>
							{/if}
							<h1
								class="font-semibold tracking-tight text-fg {isSplit
									? 'text-[1.625rem] font-bold leading-tight sm:text-3xl lg:text-4xl'
									: 'text-2xl'}"
							>
								{title}
							</h1>
							{#if subtitle}
								<p
									class="whitespace-pre-line leading-relaxed text-fg-2 max-sm:text-balance {isSplit
										? 'mt-2 text-sm sm:mt-3 sm:text-[15px] lg:mt-3.5 lg:text-base'
										: 'mt-2 max-w-sm text-sm'}"
								>
									{subtitle}
								</p>
							{/if}
						{/if}
					</div>

					<div
						class="{framed
							? 'rounded-xl border border-border bg-surface/95 p-4 shadow-2xl shadow-black/5 backdrop-blur-sm max-[22.5rem]:p-3 sm:p-7 dark:shadow-black/45'
							: ''} {isSplit ? 'lg:border-l lg:border-border/80 lg:py-1 lg:pl-11' : ''}"
					>
						{@render children()}
					</div>
				</div>
			{/key}
		</div>

		{#if !isSplit}
			{@render navigation()}
		{/if}
	</div>

	{#if isSplit}
		{@render navigation()}
	{/if}

	{#snippet navigation()}
		<nav
			class="flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-fg-3 {isSplit
				? 'relative z-10 sm:pt-4 lg:pt-0'
				: 'mt-4 sm:mt-6'}"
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
	{/snippet}
</div>

<style>
	@media (width < 40rem) {
		.auth-content :global(div:has(> button.compact)) {
			flex-wrap: wrap;
		}

		.auth-content :global(button.compact) {
			flex-grow: 1;
			min-height: 2.5rem;
		}

		.auth-content :global(input.input) {
			min-height: 2.5rem;
			font-size: 1rem;
		}

		.auth-content :global(input[type='password']) {
			padding-inline: 0.375rem;
		}

		.auth-content :global(input[type='password']::placeholder) {
			font-size: 0.75rem;
		}

		nav {
			display: block;
			text-align: center;
			text-wrap: balance;
		}

		nav > span {
			display: none;
		}

		nav > a {
			display: inline-flex;
			align-items: center;
			vertical-align: middle;
			min-height: 2.5rem;
			padding-inline: 0.5rem;
		}
	}
</style>
