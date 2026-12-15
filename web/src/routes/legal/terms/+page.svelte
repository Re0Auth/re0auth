<script lang="ts">
	import Terms from '../../../content/legal/user-agreement.md';
	import LegalLayout from '#lib/components/layouts/LegalLayout.svelte';
	import { t } from '#lib/i18n.ts';
</script>

<svelte:head>
	<title>{t('legal.terms')} — {t('site.brand')}</title>
</svelte:head>

<LegalLayout>
	<Terms />
</LegalLayout>
