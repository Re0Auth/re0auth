<script lang="ts">
	import { onMount } from 'svelte';
	import { fade } from 'svelte/transition';
	import { AlertCircle, ArrowRight, Link2, UserPlus } from 'lucide-svelte';
	import {
		apiGet,
		cancelOnboarding,
		claimOnboarding,
		completeOnboarding,
		errorMessage,
		getOnboarding,
		meSchema,
		type Me,
		type OnboardingView
	} from '#lib/api.ts';
	import AuthLayout from '#lib/components/layouts/AuthLayout.svelte';
	import ProviderIcon, { formatProviderName } from '#lib/components/ui/ProviderIcon.svelte';
	import { t } from '#lib/i18n.ts';

	let loading = $state(true);
	let busy = $state(false);
	let loadError = $state('');
	let actionError = $state('');
	let view = $state<OnboardingView | null>(null);
	let me = $state<Me | null>(null);
	let displayName = $state('');
	let mode = $state<'create' | 'attach'>('create');

	onMount(async () => {
		try {
			const [onboarding, session] = await Promise.all([
				getOnboarding(),
				apiGet('/api/me', meSchema).catch(() => null)
			]);
			view = onboarding;
			me = session;
			displayName = onboarding.display_name;
			if (session) {
				mode = 'attach';
			}
		} catch (err) {
			loadError = errorMessage(err);
		} finally {
			loading = false;
		}
	});

	async function handleCreate(): Promise<void> {
		if (!displayName.trim() || busy) return;
		busy = true;
		actionError = '';
		try {
			const outcome = await completeOnboarding(displayName.trim());
			window.location.assign(outcome.redirect_to);
		} catch (err) {
			actionError = errorMessage(err);
			busy = false;
		}
	}

	async function handleClaim(): Promise<void> {
		if (busy) return;
		busy = true;
		actionError = '';
		try {
			const outcome = await claimOnboarding();
			window.location.assign(outcome.redirect_to);
		} catch (err) {
			actionError = errorMessage(err);
			busy = false;
		}
	}

	async function handleCancel(): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			await cancelOnboarding();
		} finally {
			window.location.assign('/login');
		}
	}
</script>

<svelte:head>
	<title>{t('onboarding.title')} — {t('site.brand')}</title>
</svelte:head>

<AuthLayout title={t('onboarding.title')} subtitle={t('onboarding.subtitle')}>
	{#if loading}
		<div class="py-6 text-center text-sm text-fg-2">{t('common.loading')}</div>
	{:else if loadError || !view}
		<div class="space-y-4">
			<div class="banner-error" role="alert">
				<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
				<div>
					<p class="font-medium">{t('onboarding.expiredTitle')}</p>
					<p class="mt-0.5 opacity-90">{loadError || t('onboarding.expiredDesc')}</p>
				</div>
			</div>
			<a class="btn-primary w-full" href="/login">{t('home.login')}</a>
		</div>
	{:else}
		<div class="space-y-5">
			<div class="inline-flex items-center gap-2 rounded-lg border border-border bg-bg px-2.5 py-1 text-xs font-medium text-fg-2">
				<ProviderIcon provider={view.provider} size={14} />
				<span>{t('onboarding.sourceBadge', { provider: formatProviderName(view.provider) })}</span>
			</div>

			<div class="grid grid-cols-2 rounded-lg border border-border bg-bg p-1 text-sm">
				<button
					type="button"
					class="flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-all {mode === 'create'
						? 'bg-surface text-fg shadow-xs'
						: 'text-fg-2 hover:text-fg'}"
					onclick={() => {
						mode = 'create';
						actionError = '';
					}}
				>
					<UserPlus size={14} aria-hidden="true" />
					<span>{t('onboarding.createTab')}</span>
				</button>
				<button
					type="button"
					class="flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-all {mode === 'attach'
						? 'bg-surface text-fg shadow-xs'
						: 'text-fg-2 hover:text-fg'}"
					onclick={() => {
						mode = 'attach';
						actionError = '';
					}}
				>
					<Link2 size={14} aria-hidden="true" />
					<span>{t('onboarding.attachTab')}</span>
				</button>
			</div>

			{#if actionError}
				<div class="banner-error" role="alert">
					<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					<span>{actionError}</span>
				</div>
			{/if}

			{#key mode}
				<div in:fade={{ duration: 150 }}>
					{#if mode === 'create'}
						<form
							class="space-y-4"
							onsubmit={(e) => {
								e.preventDefault();
								handleCreate();
							}}
						>
							<div>
								<label class="mb-1.5 block text-sm font-medium text-fg" for="onboarding-name">
									{t('onboarding.displayNameLabel')}
								</label>
								<input
									id="onboarding-name"
									class="input"
									type="text"
									maxlength={64}
									required
									placeholder={t('onboarding.displayNamePlaceholder')}
									bind:value={displayName}
								/>
								<p class="mt-1.5 text-xs text-fg-3">{t('onboarding.displayNameHint')}</p>
							</div>

							<button
								type="submit"
								class="btn-primary w-full"
								disabled={busy || !displayName.trim()}
							>
								<span>{busy ? t('common.submitting') : t('onboarding.createSubmit')}</span>
								<ArrowRight size={15} aria-hidden="true" />
							</button>
						</form>
					{:else if me}
						<div class="space-y-4 rounded-lg border border-border bg-bg p-4">
							<div>
								<p class="text-sm font-medium text-fg">
									{t('onboarding.claimTitle', { name: me.user.display_name })}
								</p>
								<p class="mt-1 text-xs leading-relaxed text-fg-2">{t('onboarding.claimDesc')}</p>
							</div>
							<button type="button" class="btn-primary w-full" disabled={busy} onclick={handleClaim}>
								{busy ? t('common.submitting') : t('onboarding.claimSubmit')}
							</button>
						</div>
					{:else}
						<div class="space-y-4 rounded-lg border border-border bg-bg p-4">
							<p class="text-xs leading-relaxed text-fg-2">{t('onboarding.attachGuestHint')}</p>
							<a class="btn-secondary w-full" href="/login?return_to=%2Fonboarding">
								<span>{t('onboarding.signInExisting')}</span>
								<ArrowRight size={15} aria-hidden="true" />
							</a>
						</div>
					{/if}
				</div>
			{/key}

			<div class="border-t border-border pt-4 text-center">
				<button
					type="button"
					class="text-xs text-fg-3 transition-colors hover:text-fg"
					disabled={busy}
					onclick={handleCancel}
				>
					{t('onboarding.cancel')}
				</button>
			</div>
		</div>
	{/if}
</AuthLayout>
