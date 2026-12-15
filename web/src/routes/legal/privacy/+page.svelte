<script lang="ts">
	import Privacy from '../../../content/legal/privacy-policy.md';
	import PrivacySource from '../../../content/legal/privacy-policy.md?raw';
	import LegalLayout from '#lib/components/layouts/LegalLayout.svelte';
	import { t } from '#lib/i18n.ts';
	import { extractLegalHeadings } from '#lib/legal.ts';

	const headings = extractLegalHeadings(PrivacySource);
</script>

<svelte:head>
	<title>{t('legal.privacy')} — {t('site.brand')}</title>
</svelte:head>

<LegalLayout {headings}>
	<Privacy />
</LegalLayout>
