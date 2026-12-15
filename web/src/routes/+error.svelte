<script lang="ts">
	import { page } from '$app/state';
	import { ArrowLeft, Compass, Home } from 'lucide-svelte';
	import SiteLayout from '#lib/components/layouts/SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';

	const isNotFound = $derived(page.status === 404);
	const title = $derived(isNotFound ? t('error.notFoundTitle') : t('error.genericTitle'));
	const description = $derived(
		isNotFound ? t('error.notFoundDescription') : t('error.genericDescription')
	);
</script>

<svelte:head>
	<title>{title} — {t('site.brand')}</title>
</svelte:head>

<SiteLayout width="narrow">
	<div class="flex min-h-[60vh] flex-col items-center justify-center py-12 text-center">
		<div class="relative mb-6">
			<div class="absolute inset-0 rounded-full bg-link/15 blur-2xl" aria-hidden="true"></div>
			<div
				class="relative flex h-16 w-16 items-center justify-center rounded-2xl border border-border bg-surface text-fg shadow-sm"
			>
				<Compass size={28} strokeWidth={1.7} aria-hidden="true" />
			</div>
		</div>

		<p class="font-mono text-xs font-medium tracking-[0.28em] text-fg-3">{page.status}</p>
		<h1 class="mt-3 text-2xl font-semibold tracking-tight text-fg sm:text-3xl">{title}</h1>
		<p class="mt-3 max-w-md text-sm leading-relaxed text-fg-2">{description}</p>

		<div class="mt-7 flex flex-wrap items-center justify-center gap-2.5">
			<a class="btn-primary compact" href="/">
				<Home size={14} aria-hidden="true" />
				<span>{t('error.backHome')}</span>
			</a>
			<a class="btn-secondary compact" href="/device">{t('site.nav.device')}</a>
			<a class="btn-secondary compact" href="/about">{t('site.nav.about')}</a>
		</div>
		<a
			class="mt-4 inline-flex items-center gap-1 text-xs text-fg-3 transition-colors hover:text-fg"
			href="/login"
		>
			<ArrowLeft size={12} aria-hidden="true" />
			<span>{t('site.nav.login')}</span>
		</a>
	</div>
</SiteLayout>
