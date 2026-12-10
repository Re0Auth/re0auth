<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle } from 'lucide-svelte';
	import {
		ApiError,
		apiGet,
		apiPost,
		consentResultSchema,
		errorMessage,
		getMeCatalog,
		pendingSchema,
		readQuery,
		type CatalogConnectorItem,
		type PendingConsent
	} from '#lib/api.ts';
	import AuthLayout from '#lib/components/layouts/AuthLayout.svelte';
	import ClientBadge from '#lib/components/ui/ClientBadge.svelte';
	import MissingBindingsPanel from '#lib/components/ui/MissingBindingsPanel.svelte';
	import ScopeList from '#lib/components/ui/ScopeList.svelte';
	import { t } from '#lib/i18n.ts';

	let requestId = $state('');
	let pending = $state<PendingConsent | null>(null);
	let catalog = $state<CatalogConnectorItem[]>([]);
	let loading = $state(true);
	let submitting = $state('');
	let error = $state('');

	async function loadPending(): Promise<void> {
		if (!requestId) {
			error = t('consent.statusError');
			loading = false;
			return;
		}
		loading = true;
		error = '';
		try {
			const [pendingRes, catRes] = await Promise.all([
				apiGet(`/api/oauth/pending?request=${encodeURIComponent(requestId)}`, pendingSchema),
				getMeCatalog().catch(() => ({ connectors: [] }))
			]);
			pending = pendingRes;
			catalog = catRes.connectors;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				const returnTo = encodeURIComponent(`/consent?request=${requestId}`);
				window.location.assign(`/login?return_to=${returnTo}`);
				return;
			}
			error = errorMessage(err);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		requestId = readQuery('request') || readQuery('request_id');
		void loadPending();
	});

	async function decide(decision: 'approve' | 'deny'): Promise<void> {
		if (!pending || submitting) return;
		submitting = decision;
		error = '';
		try {
			const res = await apiPost(
				'/api/oauth/consent',
				{ request_id: pending.request_id, decision },
				consentResultSchema
			);
			window.location.assign(res.redirect_to);
		} catch (err) {
			error = errorMessage(err);
			submitting = '';
		}
	}
</script>

<svelte:head>
	<title>{t('consent.title')} — {t('site.brand')}</title>
</svelte:head>

<AuthLayout
	title={t('consent.title')}
	subtitle={pending ? t('consent.subtitle', { client: pending.client_name }) : ''}
>
	{#if loading}
		<div class="py-6 text-center text-sm text-fg-2">{t('common.loading')}</div>
	{:else if error || !pending}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{error || t('consent.statusError')}</span>
		</div>
	{:else}
		<div class="space-y-5">
			<ClientBadge
				name={pending.client_name}
				description={pending.client_description}
				homepageUrl={pending.client_homepage_url}
				logoUrl={pending.client_logo_url}
			/>

			<div>
				<h2 class="mb-2 text-xs font-medium tracking-wider text-fg-3 uppercase">
					{t('consent.scopesTitle')}
				</h2>
				<ScopeList scopes={pending.scopes} {catalog} />
			</div>

			{#if pending.missing_bindings.length > 0}
				<MissingBindingsPanel
					missing={pending.missing_bindings}
					returnTo={`/consent?request=${encodeURIComponent(pending.request_id)}`}
					onBound={loadPending}
				/>
			{/if}

			<div class="rounded-lg border border-border bg-bg px-3.5 py-2.5 text-xs text-fg-2">
				<span>{t('consent.redirectLabel')}: </span>
				<code class="mono break-all text-fg">{new URL(pending.redirect_uri).origin}</code>
			</div>

			<div class="grid grid-cols-2 gap-2.5 pt-1">
				<button
					type="button"
					class="btn-secondary"
					disabled={submitting !== ''}
					onclick={() => decide('deny')}
				>
					{submitting === 'deny' ? t('common.submitting') : t('consent.deny')}
				</button>
				<button
					type="button"
					class="btn-primary"
					disabled={submitting !== ''}
					onclick={() => decide('approve')}
				>
					{submitting === 'approve' ? t('common.submitting') : t('consent.approve')}
				</button>
			</div>
		</div>
	{/if}
</AuthLayout>
