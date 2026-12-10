<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle, ArrowRight, CheckCircle2, XCircle } from 'lucide-svelte';
	import {
		ApiError,
		apiGet,
		decideDevice,
		errorMessage,
		getMeCatalog,
		getPendingDevice,
		meSchema,
		readQuery,
		type CatalogConnectorItem,
		type Me,
		type PendingDevice
	} from '#lib/api.ts';
	import AuthLayout from '#lib/components/layouts/AuthLayout.svelte';
	import ClientBadge from '#lib/components/ui/ClientBadge.svelte';
	import MissingBindingsPanel from '#lib/components/ui/MissingBindingsPanel.svelte';
	import ScopeList from '#lib/components/ui/ScopeList.svelte';
	import { t } from '#lib/i18n.ts';

	let me = $state<Me | null>(null);
	let loadingSession = $state(true);
	let userCode = $state('');
	let pending = $state<PendingDevice | null>(null);
	let catalog = $state<CatalogConnectorItem[]>([]);
	let lookingUp = $state(false);
	let deciding = $state('');
	let lookupError = $state('');
	let resultState = $state<'approved' | 'denied' | ''>('');

	function normalizeInput(raw: string): string {
		const cleaned = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
		return cleaned.length > 4 ? `${cleaned.slice(0, 4)}-${cleaned.slice(4)}` : cleaned;
	}

	async function lookupPending(code: string): Promise<void> {
		const formatted = normalizeInput(code);
		if (formatted.replace('-', '').length !== 8) {
			lookupError = t('device.notFound');
			return;
		}
		lookingUp = true;
		lookupError = '';
		try {
			const [deviceRes, catRes] = await Promise.all([
				getPendingDevice(formatted),
				getMeCatalog().catch(() => ({ connectors: [] }))
			]);
			pending = deviceRes;
			catalog = catRes.connectors;
			userCode = deviceRes.user_code;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				me = null;
				return;
			}
			pending = null;
			lookupError = errorMessage(err);
		} finally {
			lookingUp = false;
		}
	}

	onMount(async () => {
		const queryCode = readQuery('user_code');
		if (queryCode) {
			userCode = normalizeInput(queryCode);
		}
		try {
			me = await apiGet('/api/me', meSchema);
			if (userCode.replace('-', '').length === 8) {
				await lookupPending(userCode);
			}
		} catch {
			me = null;
		} finally {
			loadingSession = false;
		}
	});

	async function handleDecide(decision: 'approve' | 'deny'): Promise<void> {
		if (!pending || deciding) return;
		deciding = decision;
		lookupError = '';
		try {
			await decideDevice(pending.user_code, decision);
			resultState = decision === 'approve' ? 'approved' : 'denied';
			pending = null;
		} catch (err) {
			lookupError = errorMessage(err);
		} finally {
			deciding = '';
		}
	}

	const returnHref = $derived(
		userCode
			? `/login?return_to=${encodeURIComponent(`/device?user_code=${userCode}&mode=spa`)}`
			: '/login?return_to=%2Fdevice%3Fmode%3Dspa'
	);
</script>

<svelte:head>
	<title>{t('device.title')} — {t('site.brand')}</title>
</svelte:head>

<AuthLayout title={t('device.title')} subtitle={t('device.subtitle')}>
	{#if loadingSession}
		<div class="py-6 text-center text-sm text-fg-2">{t('common.loading')}</div>
	{:else if !me}
		<div class="space-y-4">
			<div class="banner-info">
				<span>{t('device.signInRequired')}</span>
			</div>
			<a class="btn-primary w-full" href={returnHref}>
				<span>{t('device.signInNow')}</span>
				<ArrowRight size={15} aria-hidden="true" />
			</a>
		</div>
	{:else if resultState === 'approved'}
		<div class="space-y-4 text-center">
			<div class="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-emerald-500/12 text-success">
				<CheckCircle2 size={22} aria-hidden="true" />
			</div>
			<div>
				<h2 class="text-base font-semibold text-fg">{t('device.approvedTitle')}</h2>
				<p class="mt-1 text-sm text-fg-2">{t('device.approvedDesc')}</p>
			</div>
			<button
				type="button"
				class="btn-secondary w-full"
				onclick={() => {
					resultState = '';
					userCode = '';
					pending = null;
				}}
			>
				{t('device.another')}
			</button>
		</div>
	{:else if resultState === 'denied'}
		<div class="space-y-4 text-center">
			<div class="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-rose-500/12 text-danger">
				<XCircle size={22} aria-hidden="true" />
			</div>
			<div>
				<h2 class="text-base font-semibold text-fg">{t('device.deniedTitle')}</h2>
				<p class="mt-1 text-sm text-fg-2">{t('device.deniedDesc')}</p>
			</div>
			<button
				type="button"
				class="btn-secondary w-full"
				onclick={() => {
					resultState = '';
					userCode = '';
					pending = null;
				}}
			>
				{t('device.another')}
			</button>
		</div>
	{:else if pending}
		<div class="space-y-5">
			<div class="flex items-center justify-between rounded-lg border border-border bg-bg px-3.5 py-2.5">
				<span class="text-xs font-medium text-fg-2">{t('device_code_label')}</span>
				<span class="mono text-sm font-semibold tracking-wider text-fg">{pending.user_code}</span>
			</div>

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
					returnTo={`/device?user_code=${encodeURIComponent(pending.user_code)}`}
					onBound={() => lookupPending(pending!.user_code)}
				/>
			{/if}

			{#if lookupError}
				<div class="banner-error" role="alert">
					<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					<span>{lookupError}</span>
				</div>
			{/if}

			<div class="grid grid-cols-2 gap-2.5 pt-1">
				<button
					type="button"
					class="btn-secondary"
					disabled={deciding !== ''}
					onclick={() => handleDecide('deny')}
				>
					{deciding === 'deny' ? t('common.submitting') : t('device.deny')}
				</button>
				<button
					type="button"
					class="btn-primary"
					disabled={deciding !== ''}
					onclick={() => handleDecide('approve')}
				>
					{deciding === 'approve' ? t('common.submitting') : t('device.approve')}
				</button>
			</div>
		</div>
	{:else}
		<form
			class="space-y-4"
			onsubmit={(e) => {
				e.preventDefault();
				lookupPending(userCode);
			}}
		>
			<div>
				<label class="mb-1.5 block text-sm font-medium text-fg" for="device-user-code">
					{t('device.codeLabel')}
				</label>
				<input
					id="device-user-code"
					class="input mono text-center text-lg tracking-widest uppercase"
					type="text"
					maxlength={9}
					required
					autocomplete="off"
					placeholder={t('device.codePlaceholder')}
					value={userCode}
					oninput={(e) => {
						userCode = normalizeInput(e.currentTarget.value);
						lookupError = '';
					}}
				/>
			</div>

			{#if lookupError}
				<div class="banner-error" role="alert">
					<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					<span>{lookupError}</span>
				</div>
			{/if}

			<button
				type="submit"
				class="btn-primary w-full"
				disabled={lookingUp || userCode.replace('-', '').length !== 8}
			>
				{lookingUp ? t('common.loading') : t('device.lookup')}
			</button>
		</form>
	{/if}
</AuthLayout>
