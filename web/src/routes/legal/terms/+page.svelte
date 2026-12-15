<script lang="ts">
	import Terms from '../../../content/legal/user-agreement.md';
	import TermsSource from '../../../content/legal/user-agreement.md?raw';
	import LegalLayout from '#lib/components/layouts/LegalLayout.svelte';
	import { t } from '#lib/i18n.ts';
	import { extractLegalHeadings } from '#lib/legal.ts';

	const headings = extractLegalHeadings(TermsSource);
</script>

<svelte:head>
	<title>{t('legal.terms')} — {t('site.brand')}</title>
</svelte:head>

<LegalLayout {headings}>
	<Terms />
</LegalLayout>
