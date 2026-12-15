<script lang="ts">
	import { KeyRound } from 'lucide-svelte';
	import { t } from '#lib/i18n.ts';
</script>

<footer class="border-t border-border bg-bg">
	<div
		class="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-6 text-xs text-fg-3 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8"
	>
		<div class="flex items-center gap-2">
			<KeyRound size={13} strokeWidth={1.8} aria-hidden="true" />
			<span>{t('site.footer.tagline')}</span>
		</div>
		<div class="flex flex-wrap items-center gap-5">
			<a class="transition-colors hover:text-fg" href="/legal/terms">{t('site.footer.terms')}</a>
			<a class="transition-colors hover:text-fg" href="/legal/privacy">{t('site.footer.privacy')}</a>
			<a class="transition-colors hover:text-fg" href="/about">{t('site.nav.about')}</a>
			<a class="transition-colors hover:text-fg" href="/device">{t('site.nav.device')}</a>
			<a class="transition-colors hover:text-fg" href="/openapi.json">{t('site.footer.openapi')}</a>
		</div>
	</div>
</footer>
