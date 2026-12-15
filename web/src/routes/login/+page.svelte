<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle, ArrowRight, CheckCircle2 } from 'lucide-svelte';
	import {
		codeMessage,
		errorMessage,
		fetchProviders,
		readQuery,
		startLogin,
		type Provider
	} from '#lib/api.ts';
	import AuthLayout from '#lib/components/layouts/AuthLayout.svelte';
	import ProviderIcon, { formatProviderName } from '#lib/components/ui/ProviderIcon.svelte';
	import { t } from '#lib/i18n.ts';

	let providers = $state<Provider[]>([]);
	let loading = $state(true);
	let loadError = $state('');
	let authError = $state('');
	let signedOut = $state(false);
	let returnTo = $state('/account');

	onMount(async () => {
		returnTo = readQuery('return_to') || '/account';
		authError = readQuery('auth_error');
		signedOut = readQuery('signed_out') === '1';
		try {
			providers = await fetchProviders();
		} catch (err) {
			loadError = errorMessage(err);
		} finally {
			loading = false;
		}
	});
</script>

<svelte:head>
	<title>{t('login.title')} — {t('site.brand')}</title>
</svelte:head>

<AuthLayout title={t('login.title')} subtitle={t('login.subtitle')} framed={false}>
	{#if signedOut}
		<div class="banner-info mb-4" role="status">
			<CheckCircle2 size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{t('login.signedOut')}</span>
		</div>
	{/if}

	{#if authError}
		<div class="banner-error mb-4" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{codeMessage(authError)}</span>
		</div>
	{/if}

	{#if loading}
		<div class="grid gap-2.5" aria-busy="true">
			<div class="h-11 animate-pulse rounded-lg border border-border bg-surface-2/60"></div>
			<div class="h-11 animate-pulse rounded-lg border border-border bg-surface-2/40"></div>
		</div>
	{:else if loadError}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{loadError}</span>
		</div>
	{:else if providers.length === 0}
		<div class="rounded-lg border border-border bg-bg px-4 py-6 text-center text-sm text-fg-2">
			{t('login.noProviders')}
		</div>
	{:else}
		<div class="grid gap-2.5">
			{#each providers as provider (provider.name)}
				{@const label = formatProviderName(provider.name, provider.display_name)}
				<button
					type="button"
					class="btn-secondary group min-h-11 w-full justify-between px-4"
					onclick={() => startLogin(returnTo, provider.name)}
				>
					<span class="flex items-center gap-3">
						<ProviderIcon provider={provider.name} size={18} />
						<span>{t('login.continueWith', { provider: label })}</span>
					</span>
					<ArrowRight
						size={15}
						class="text-fg-3 transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-fg"
						aria-hidden="true"
					/>
				</button>
			{/each}
		</div>
	{/if}
</AuthLayout>
