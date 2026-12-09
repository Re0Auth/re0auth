<script lang="ts">
	import { ArrowRight, KeyRound, Lock, Sliders } from 'lucide-svelte';
	import SiteLayout from '#lib/components/layouts/SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';
</script>

<svelte:head>
	<title>{t('about.title')} — {t('site.brand')}</title>
</svelte:head>

<SiteLayout width="narrow">
	<div class="space-y-8">
		<div>
			<h1 class="text-2xl font-semibold tracking-tight text-fg sm:text-3xl">
				{t('about.title')}
			</h1>
			<p class="mt-2.5 text-base leading-relaxed text-fg-2">{t('about.subtitle')}</p>
		</div>

		<div class="grid gap-4">
			<div class="surface-card flex items-start gap-4 p-5">
				<div
					class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-bg text-fg"
				>
					<KeyRound size={17} aria-hidden="true" />
				</div>
				<div>
					<h2 class="text-sm font-semibold text-fg">{t('about.cards.oidc.title')}</h2>
					<p class="mt-1 text-sm leading-relaxed text-fg-2">{t('about.cards.oidc.desc')}</p>
				</div>
			</div>

			<div class="surface-card flex items-start gap-4 p-5">
				<div
					class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-bg text-fg"
				>
					<Lock size={17} aria-hidden="true" />
				</div>
				<div>
					<h2 class="text-sm font-semibold text-fg">{t('about.cards.vault.title')}</h2>
					<p class="mt-1 text-sm leading-relaxed text-fg-2">{t('about.cards.vault.desc')}</p>
				</div>
			</div>

			<div class="surface-card flex items-start gap-4 p-5">
				<div
					class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-bg text-fg"
				>
					<Sliders size={17} aria-hidden="true" />
				</div>
				<div>
					<h2 class="text-sm font-semibold text-fg">{t('about.cards.control.title')}</h2>
					<p class="mt-1 text-sm leading-relaxed text-fg-2">{t('about.cards.control.desc')}</p>
				</div>
			</div>
		</div>

		<div class="surface-card p-5">
			<h2 class="text-xs font-medium tracking-wider text-fg-3 uppercase">{t('about.links.title')}</h2>
			<div class="mt-3 flex flex-wrap gap-2.5">
				<a class="btn-primary compact" href="/account">
					<span>{t('home.enterAccount')}</span>
					<ArrowRight size={14} aria-hidden="true" />
				</a>
				<a class="btn-secondary compact" href="/device">{t('site.nav.device')}</a>
				<a class="btn-secondary compact" href="/openapi.json">{t('site.footer.openapi')}</a>
			</div>
		</div>
	</div>
</SiteLayout>
