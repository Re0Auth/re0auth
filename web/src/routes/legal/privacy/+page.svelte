<script lang="ts">
	import Privacy from '../../../content/legal/privacy-policy.md';
	import LegalLayout from '#lib/components/layouts/LegalLayout.svelte';
	import { t } from '#lib/i18n.ts';
</script>

<svelte:head>
	<title>{t('legal.privacy')} — {t('site.brand')}</title>
</svelte:head>

<LegalLayout>
	<Privacy />
</LegalLayout>
