<script lang="ts">
	import { ArrowRight, KeyRound, Lock, Sliders } from 'lucide-svelte';
	import SiteLayout from '#lib/components/layouts/SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';
</script>

<svelte:head>
	<title>{t('about.title')} — {t('site.brand')}</title>
</svelte:head>

<SiteLayout width="default">
	<div class="mx-auto max-w-6xl space-y-16 py-4 sm:py-10 lg:space-y-24">
		<section class="grid gap-10 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,0.85fr)] lg:items-end lg:gap-16">
			<div>
				<p class="mb-4 text-xs font-medium tracking-[0.18em] text-fg-3 uppercase">
					{t('about.title')}
				</p>
				<h1
					class="text-4xl leading-[1.08] font-semibold tracking-tighter text-fg sm:text-5xl lg:text-6xl"
				>
					{t('about.heroTitle')}
				</h1>
			</div>

			<div class="lg:pb-1">
				<p class="text-base leading-relaxed text-fg-2 sm:text-lg">{t('about.subtitle')}</p>
				<div class="mt-7 flex flex-wrap items-center gap-3">
					<a class="btn-primary" href="/account">
						<span>{t('home.enterAccount')}</span>
						<ArrowRight size={16} aria-hidden="true" />
					</a>
					<a class="btn-secondary" href="/device">{t('site.nav.device')}</a>
					<a class="btn-secondary" href="/openapi.json">{t('site.footer.openapi')}</a>
				</div>
			</div>
		</section>

		<section class="grid gap-10 sm:grid-cols-3 sm:gap-8 lg:gap-14">
			<div>
				<KeyRound size={18} class="text-fg-3" aria-hidden="true" />
				<h2 class="mt-4 text-xs font-medium tracking-wider text-fg-3 uppercase">
					{t('about.cards.oidc.title')}
				</h2>
				<p class="mt-2 text-base leading-snug text-fg">{t('about.cards.oidc.desc')}</p>
			</div>

			<div>
				<Lock size={18} class="text-fg-3" aria-hidden="true" />
				<h2 class="mt-4 text-xs font-medium tracking-wider text-fg-3 uppercase">
					{t('about.cards.vault.title')}
				</h2>
				<p class="mt-2 text-base leading-snug text-fg">{t('about.cards.vault.desc')}</p>
			</div>

			<div>
				<Sliders size={18} class="text-fg-3" aria-hidden="true" />
				<h2 class="mt-4 text-xs font-medium tracking-wider text-fg-3 uppercase">
					{t('about.cards.control.title')}
				</h2>
				<p class="mt-2 text-base leading-snug text-fg">{t('about.cards.control.desc')}</p>
			</div>
		</section>
	</div>
</SiteLayout>
