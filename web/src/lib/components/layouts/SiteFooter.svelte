<script lang="ts">
	import { KeyRound } from 'lucide-svelte';
	import { getLocale, setLocale, t, type Locale } from '#lib/i18n.ts';
</script>

<footer class="border-t border-border bg-bg">
	<div
		class="mx-auto flex max-w-5xl flex-col gap-4 px-4 py-8 text-xs text-fg-3 sm:flex-row sm:items-center sm:justify-between sm:px-6"
	>
		<div class="flex items-center gap-2">
			<KeyRound size={13} strokeWidth={1.8} aria-hidden="true" />
			<span>{t('site.footer.tagline')}</span>
		</div>
		<div class="flex flex-wrap items-center gap-4">
			<a class="transition-colors hover:text-fg" href="/about">{t('site.nav.about')}</a>
			<a class="transition-colors hover:text-fg" href="/device">{t('site.nav.device')}</a>
			<a class="transition-colors hover:text-fg" href="/openapi.json">{t('site.footer.openapi')}</a>
			<label class="flex items-center gap-1.5">
				<span>{t('language')}</span>
				<select
					class="rounded-md border border-border bg-surface px-2 py-1 text-xs text-fg"
					value={getLocale()}
					onchange={(event) => setLocale(event.currentTarget.value as Locale)}
				>
					<option value="zh-CN">中文</option>
					<option value="en">English</option>
				</select>
			</label>
		</div>
	</div>
</footer>
