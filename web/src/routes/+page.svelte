<script lang="ts">
	import { ArrowRight, KeyRound, Laptop, Layers, ShieldCheck } from 'lucide-svelte';
	import { getSession } from '#lib/session.svelte.ts';
	import { t } from '#lib/i18n.ts';

	const me = $derived(getSession());
</script>

<svelte:head>
	<title>{t('site.brand')} — {t('home.title')}</title>
</svelte:head>

<div class="mx-auto max-w-5xl space-y-8 py-8 sm:space-y-10 sm:py-10">
	<section class="text-center">
		<div
			class="inline-flex items-center gap-2 rounded-lg border border-border bg-surface px-3 py-1 text-xs font-medium text-fg-2"
		>
			<span class="h-1.5 w-1.5 rounded-full bg-link" aria-hidden="true"></span>
			<span>{t('home.badge')}</span>
		</div>

		<h1 class="mt-5 text-4xl font-semibold tracking-tight text-fg sm:text-5xl">
			{t('home.title')}
		</h1>
		<p class="mx-auto mt-4 max-w-2xl text-base leading-relaxed text-fg-2 sm:text-lg">
			{t('home.subtitle')}
		</p>
		<p class="mx-auto mt-4 max-w-3xl text-sm leading-relaxed text-fg-3">
			{t('home.disclaimer')}
			<a class="text-fg-2 underline decoration-border-strong underline-offset-4 transition-colors hover:text-fg" href="/legal/terms">{t('site.footer.terms')}</a>
			<span aria-hidden="true"> · </span>
			<a class="text-fg-2 underline decoration-border-strong underline-offset-4 transition-colors hover:text-fg" href="/legal/privacy">{t('site.footer.privacy')}</a>
		</p>

		<div class="mt-8 flex flex-wrap items-center justify-center gap-3">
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

	<section class="grid gap-4 sm:grid-cols-3">
		<div class="surface-card p-5 transition-colors hover:border-border-strong">
			<KeyRound size={20} class="text-fg-2" aria-hidden="true" />
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.identity.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.identity.desc')}</p>
		</div>

		<div class="surface-card p-5 transition-colors hover:border-border-strong">
			<Layers size={20} class="text-fg-2" aria-hidden="true" />
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.bindings.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.bindings.desc')}</p>
		</div>

		<div class="surface-card p-5 transition-colors hover:border-border-strong">
			<ShieldCheck size={20} class="text-fg-2" aria-hidden="true" />
			<h2 class="mt-4 text-sm font-semibold text-fg">{t('home.features.gateway.title')}</h2>
			<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('home.features.gateway.desc')}</p>
		</div>
	</section>

	<section class="surface-card p-6 sm:p-7">
		<h2 class="text-base font-semibold text-fg">{t('home.howto.title')}</h2>
		<ol class="mt-5 grid gap-6 sm:grid-cols-2 lg:grid-cols-4">
			<li>
				<span class="text-xs font-medium text-fg-3" aria-hidden="true">1</span>
				<p class="mt-2 text-sm leading-relaxed text-fg-2">{t('home.howto.steps.signin')}</p>
			</li>
			<li>
				<span class="text-xs font-medium text-fg-3" aria-hidden="true">2</span>
				<p class="mt-2 text-sm leading-relaxed text-fg-2">{t('home.howto.steps.bind')}</p>
			</li>
			<li>
				<span class="text-xs font-medium text-fg-3" aria-hidden="true">3</span>
				<p class="mt-2 text-sm leading-relaxed text-fg-2">{t('home.howto.steps.authorize')}</p>
			</li>
			<li>
				<span class="text-xs font-medium text-fg-3" aria-hidden="true">4</span>
				<p class="mt-2 text-sm leading-relaxed text-fg-2">{t('home.howto.steps.query')}</p>
			</li>
		</ol>
	</section>
</div>
