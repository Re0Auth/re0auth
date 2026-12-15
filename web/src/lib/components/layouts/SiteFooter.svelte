<script lang="ts">
	import { t } from '#lib/i18n.ts';
</script>

<footer class="border-t border-border bg-bg">
	<div
		class="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-6 text-xs text-fg-3 max-sm:text-center sm:flex-row sm:items-center sm:justify-between sm:gap-4 sm:px-6 sm:py-8 lg:px-8"
	>
		<div class="space-y-0.5">
			<div class="text-sm font-semibold tracking-tight text-fg">{t('site.brand')}</div>
			<div class="text-xs text-fg-3">{t('site.footer.description')}</div>
		</div>
		<div class="text-balance max-sm:*:inline-flex max-sm:*:min-h-10 max-sm:*:items-center max-sm:*:px-2 sm:flex sm:flex-wrap sm:items-center sm:gap-5">
			<a class="transition-colors hover:text-fg" href="/legal/terms">{t('site.footer.terms')}</a>
			<a class="transition-colors hover:text-fg" href="/legal/privacy">{t('site.footer.privacy')}</a>
			<a class="transition-colors hover:text-fg" href="/about">{t('site.nav.about')}</a>
			<a class="transition-colors hover:text-fg" href="/device">{t('site.nav.device')}</a>
			<a class="transition-colors hover:text-fg" href="/openapi.json">{t('site.footer.openapi')}</a>
		</div>
	</div>
</footer>
