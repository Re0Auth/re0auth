<script lang="ts">
	import { onMount } from 'svelte';
	import { cubicOut } from 'svelte/easing';
	import { fly } from 'svelte/transition';
	import { AlertCircle, ArrowLeft, ArrowRight, CheckCircle2, Loader2, XCircle } from 'lucide-svelte';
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
	import InputOtp from '#lib/components/ui/InputOtp.svelte';
	import MissingBindingsPanel from '#lib/components/ui/MissingBindingsPanel.svelte';
	import ScopeList from '#lib/components/ui/ScopeList.svelte';
	import { t } from '#lib/i18n.ts';
	import { motionSafe } from '#lib/motion.ts';

	let me = $state<Me | null>(null);
	let loadingSession = $state(true);
	let userCode = $state('');
	let pending = $state<PendingDevice | null>(null);
	let displayPending = $state<PendingDevice | null>(null);
	let catalog = $state<CatalogConnectorItem[]>([]);
	let lookingUp = $state(false);
	let deciding = $state('');
	let lookupError = $state('');
	let resultState = $state<'approved' | 'denied' | ''>('');
	let lookupSeq = 0;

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
		const seq = ++lookupSeq;
		lookingUp = true;
		lookupError = '';
		try {
			const [deviceRes, catRes] = await Promise.all([
				getPendingDevice(formatted),
				getMeCatalog().catch(() => ({ connectors: [] }))
			]);
			if (seq !== lookupSeq || resultState) return;
			pending = deviceRes;
			displayPending = deviceRes;
			catalog = catRes.connectors;
			userCode = deviceRes.user_code;
		} catch (err) {
			if (seq !== lookupSeq) return;
			if (err instanceof ApiError && err.status === 401) {
				me = null;
				pending = null;
				displayPending = null;
				resultState = '';
				return;
			}
			pending = null;
			lookupError = errorMessage(err);
		} finally {
			if (seq === lookupSeq) {
				lookingUp = false;
			}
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
		const code = pending.user_code;
		const seq = lookupSeq;
		deciding = decision;
		lookupError = '';
		try {
			await decideDevice(code, decision);
			if (seq !== lookupSeq || pending?.user_code !== code) return;
			lookupSeq += 1;
			lookingUp = false;
			resultState = decision === 'approve' ? 'approved' : 'denied';
			pending = null;
		} catch (err) {
			if (seq === lookupSeq && pending?.user_code === code) {
				lookupError = errorMessage(err);
			}
		} finally {
			deciding = '';
		}
	}

	const returnHref = $derived(
		userCode
			? `/login?return_to=${encodeURIComponent(`/device?user_code=${userCode}&mode=spa`)}`
			: '/login?return_to=%2Fdevice%3Fmode%3Dspa'
	);

	const inReview = $derived(Boolean(pending || resultState));

	const stageKey = $derived(
		loadingSession
			? 'loading'
			: !me
				? 'signin'
				: inReview
					? `review-${displayPending?.user_code ?? ''}`
					: 'entry'
	);

	function resetToCodeEntry(): void {
		if (deciding || lookingUp) return;
		lookupSeq += 1;
		pending = null;
		displayPending = null;
		lookupError = '';
		resultState = '';
		userCode = '';
	}
</script>

<svelte:head>
	<title>{t('device.title')} — {t('site.brand')}</title>
</svelte:head>

{#snippet pendingLeft()}
	{#if displayPending}
		<div class="w-full space-y-4">
			<div class="flex items-center justify-between gap-3">
				<h1 class="text-xl font-bold tracking-tight text-fg sm:text-2xl lg:text-[26px]">
					{t('device.title')}
				</h1>
				{#if !resultState}
					<button
						type="button"
						class="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-xs text-fg-3 transition-colors hover:bg-hover hover:text-fg disabled:cursor-not-allowed disabled:opacity-55 max-sm:min-h-10 max-sm:shrink-0"
						disabled={deciding !== '' || lookingUp}
						onclick={resetToCodeEntry}
					>
						<ArrowLeft size={12} aria-hidden="true" />
						<span>{t('common.back')}</span>
					</button>
				{/if}
			</div>

			<div
				class="flex items-center justify-between rounded-lg border border-border bg-surface px-3.5 py-2.5"
			>
				<span class="text-xs font-medium text-fg-2">{t('device_code_label')}</span>
				<span class="mono text-sm font-semibold tracking-widest text-fg">
					{displayPending.user_code}
				</span>
			</div>

			<ClientBadge
				name={displayPending.client_name}
				description={displayPending.client_description}
				homepageUrl={displayPending.client_homepage_url}
				logoUrl={displayPending.client_logo_url}
			/>
		</div>
	{/if}
{/snippet}

<AuthLayout
	title={t('device.title')}
	subtitle={t('device.subtitle')}
	layout="split"
	framed={false}
	showLogo={false}
	transitionKey={stageKey}
	left={!loadingSession && inReview ? pendingLeft : undefined}
>
	{#if loadingSession}
		<div class="py-6 text-center text-sm text-fg-2">{t('common.loading')}</div>
	{:else if !me}
		<div class="space-y-4">
			<div class="banner-info">
				<span>{t('device.signInRequired')}</span>
			</div>
			<a class="btn-primary w-full max-sm:min-h-11" href={returnHref}>
				<span>{t('device.signInNow')}</span>
				<ArrowRight size={15} aria-hidden="true" />
			</a>
		</div>
	{:else if inReview}
		<div class="grid items-center max-sm:grid-cols-1">
			{#key resultState || 'pending'}
				<div
					class="col-start-1 row-start-1"
					in:fly={motionSafe({ y: 12, duration: 280, delay: 80, easing: cubicOut })}
					out:fly={motionSafe({ y: -10, duration: 170, easing: cubicOut })}
				>
					{#if resultState === 'approved'}
						<div class="space-y-4 py-4 text-center">
							<div
								class="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-500/12 text-success"
							>
								<CheckCircle2 size={24} aria-hidden="true" />
							</div>
							<div>
								<h2 class="text-base font-semibold text-fg">{t('device.approvedTitle')}</h2>
								<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('device.approvedDesc')}</p>
							</div>
						</div>
					{:else if resultState === 'denied'}
						<div class="space-y-4 py-4 text-center">
							<div
								class="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-rose-500/12 text-danger"
							>
								<XCircle size={24} aria-hidden="true" />
							</div>
							<div>
								<h2 class="text-base font-semibold text-fg">{t('device.deniedTitle')}</h2>
								<p class="mt-1.5 text-sm leading-relaxed text-fg-2">{t('device.deniedDesc')}</p>
							</div>
						</div>
					{:else if displayPending}
						{@const reviewedCode = displayPending.user_code}
						<div class="space-y-4">
							<div>
								<h2 class="mb-2.5 text-xs font-medium tracking-wider text-fg-3 uppercase">
									{t('consent.scopesTitle')}
								</h2>
								<ScopeList scopes={displayPending.scopes} {catalog} />
							</div>

							{#if displayPending.missing_bindings.length > 0}
								<MissingBindingsPanel
									missing={displayPending.missing_bindings}
									returnTo={`/device?user_code=${encodeURIComponent(displayPending.user_code)}`}
									onBound={() => {
										if (pending?.user_code === reviewedCode && !resultState) {
											void lookupPending(reviewedCode);
										}
									}}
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
									class="btn-secondary max-sm:min-h-11 max-sm:px-2"
									disabled={deciding !== ''}
									onclick={() => handleDecide('deny')}
								>
									{deciding === 'deny' ? t('common.submitting') : t('device.deny')}
								</button>
								<button
									type="button"
									class="btn-primary max-sm:min-h-11 max-sm:px-2"
									disabled={deciding !== ''}
									onclick={() => handleDecide('approve')}
								>
									{deciding === 'approve' ? t('common.submitting') : t('device.approve')}
								</button>
							</div>
						</div>
					{/if}
				</div>
			{/key}
		</div>
	{:else}
		<!-- Keep the code boxes above the on-screen keyboard on narrow screens. -->
		<form
			class="space-y-4 max-sm:portrait:pb-[20dvh]"
			onsubmit={(e) => {
				e.preventDefault();
				if (userCode.replace('-', '').length === 8) {
					void lookupPending(userCode);
				}
			}}
		>
			<InputOtp
				id="device-user-code"
				length={8}
				groups={[4, 4]}
				ariaLabel={t('device.codeLabel')}
				value={userCode}
				invalid={Boolean(lookupError)}
				autofocus={true}
				onvaluechange={(raw) => {
					lookupSeq += 1;
					lookingUp = false;
					userCode = normalizeInput(raw);
					lookupError = '';
				}}
				oncomplete={(raw) => {
					void lookupPending(raw);
				}}
			/>

			{#if lookingUp}
				<div class="flex items-center gap-2 text-xs text-fg-2" role="status" aria-live="polite">
					<Loader2 size={14} class="animate-spin text-link" aria-hidden="true" />
					<span>{t('common.submitting')}</span>
				</div>
			{:else if lookupError}
				<div class="banner-error" role="alert">
					<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					<span>{lookupError}</span>
				</div>
				<button
					type="button"
					class="btn-primary w-full max-sm:min-h-11"
					onclick={() => void lookupPending(userCode)}
				>
					{t('device.retry')}
				</button>
			{/if}
		</form>
	{/if}
</AuthLayout>
