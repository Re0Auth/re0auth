<script lang="ts">
	import { onMount } from 'svelte';
	import { ArrowRight, KeyRound, Laptop, Layers, ShieldCheck } from 'lucide-svelte';
	import { apiGet, meSchema, type Me } from '#lib/api.ts';
	import SiteLayout from '#lib/components/layouts/SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';

	let me = $state<Me | null>(null);

	onMount(async () => {
		try {
			me = await apiGet('/api/me', meSchema);
		} catch {
			me = null;
		}
	});
</script>

<svelte:head>
	<title>{t('site.brand')} — {t('home.title')}</title>
</svelte:head>

<SiteLayout>
	<section class="mx-auto max-w-3xl py-8 sm:py-14">
		<div
			class="inline-flex items-center gap-2 rounded-full border border-border bg-surface px-3 py-1 text-xs font-medium text-fg-2"
		>
			<span class="h-1.5 w-1.5 rounded-full bg-link" aria-hidden="true"></span>
			<span>{t('home.badge')}</span>
		</div>

		<h1 class="mt-5 text-3xl font-semibold tracking-tight text-fg sm:text-5xl">
			{t('home.title')}
		</h1>
		<p class="mt-4 max-w-2xl text-base leading-relaxed text-fg-2 sm:text-lg">
			{t('home.subtitle')}
		</p>

		<div class="mt-8 flex flex-wrap items-center gap-3">
			{#if me}
				<a class="btn-primary" href="/account">
					<span>{t('home.enterAccount')}</span>
					<ArrowRight size={16} aria-hidden="true" />
				</a>
			{:else}
				<a class="btn-primary" href="/login">
					<span>{t('home.login')}</span>
					<ArrowRight size={16} aria-hidden="true" />
				</a>
			{/if}
			<a class="btn-secondary" href="/device">
				<Laptop size={16} aria-hidden="true" />
				<span>{t('home.approveDevice')}</span>
			</a>
		</div>
	</section>

	<section class="mt-6 grid gap-4 sm:grid-cols-3">
		<div class="surface-card p-5">
			<div
				class="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-bg text-fg"
			>
				<KeyRound size={17} aria-hidden="true" />
			</div>
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.identity.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.identity.desc')}</p>
		</div>

		<div class="surface-card p-5">
			<div
				class="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-bg text-fg"
			>
				<Layers size={17} aria-hidden="true" />
			</div>
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.bindings.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.bindings.desc')}</p>
		</div>

		<div class="surface-card p-5">
			<div
				class="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-bg text-fg"
			>
				<ShieldCheck size={17} aria-hidden="true" />
			</div>
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.gateway.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.gateway.desc')}</p>
		</div>
	</section>
</SiteLayout>
