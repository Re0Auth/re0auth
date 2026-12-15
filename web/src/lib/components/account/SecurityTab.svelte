<script lang="ts">
	import { ArrowRight, KeyRound, Laptop, LogOut, Trash2 } from 'lucide-svelte';
	import {
		apiDelete,
		apiPost,
		apiPostNoContent,
		errorMessage,
		identityAttachStartSchema,
		revokeSession,
		type Identity,
		type Provider,
		type SessionItem
	} from '#lib/api.ts';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import ProviderIcon, { formatProviderName } from '#lib/components/ui/ProviderIcon.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { formatDateTime, formatRelative, t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let {
		identities,
		providers,
		sessions,
		onChanged
	}: {
		identities: Identity[];
		providers: Provider[];
		sessions: SessionItem[];
		onChanged: () => Promise<void> | void;
	} = $props();

	let busy = $state(false);
	let detachTarget = $state<Identity | null>(null);
	let detachOpen = $state(false);

	async function startAttach(idpName?: string): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			const res = await apiPost(
				'/api/me/identities/begin',
				idpName ? { idp: idpName } : {},
				identityAttachStartSchema
			);
			window.location.assign(res.authorization_url);
		} catch (err) {
			toast.error(errorMessage(err));
			busy = false;
		}
	}

	async function confirmDetach(): Promise<void> {
		if (!detachTarget || busy) return;
		busy = true;
		try {
			await apiDelete(`/api/me/identities/${encodeURIComponent(detachTarget.id)}`);
			toast.success(t('account.security.detachedToast'));
			detachOpen = false;
			detachTarget = null;
			await onChanged();
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	async function handleRevokeSession(session: SessionItem): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			await revokeSession(session.id);
			if (session.current) {
				window.location.assign('/login?signed_out=1');
				return;
			}
			toast.success(t('account.security.sessionRevoked'));
			await onChanged();
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	async function handleLogoutAll(): Promise<void> {
		if (busy) return;
		busy = true;
		try {
			await apiPostNoContent('/api/logout-all');
			toast.success(t('account.security.allLoggedOut'));
			window.location.assign('/login?signed_out=1');
		} catch (err) {
			toast.error(errorMessage(err));
			busy = false;
		}
	}
</script>

<div class="space-y-8">
	<section class="space-y-3">
		<div>
			<h2 class="text-base font-semibold text-fg">{t('account.security.identitiesTitle')}</h2>
			<p class="mt-0.5 text-sm text-fg-2">{t('account.security.identitiesDesc')}</p>
		</div>

		<div class="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface">
			{#each identities as item (item.id)}
				<div class="flex items-center justify-between gap-4 px-4 py-3.5">
					<div class="flex min-w-0 items-center gap-3">
						<span
							class="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-bg text-fg-2"
						>
							<KeyRound size={14} aria-hidden="true" />
						</span>
						<div class="min-w-0">
							<div class="flex items-center gap-2">
								<span class="text-sm font-medium text-fg">
									{item.display_label || item.provider || item.issuer}
								</span>
								{#if item.provider}
									<span class="rounded-md border border-border bg-bg px-1.5 py-0.5 text-xs text-fg-2">
										{item.provider}
									</span>
								{/if}
							</div>
							<p class="mono truncate text-xs text-fg-3">{item.issuer}</p>
						</div>
					</div>

					<button
						type="button"
						class="btn-danger compact shrink-0"
						disabled={busy || identities.length <= 1}
						title={identities.length <= 1 ? t('account.security.lastIdentityHint') : ''}
						onclick={() => {
							detachTarget = item;
							detachOpen = true;
						}}
					>
						<Trash2 size={13} aria-hidden="true" />
						<span>{t('account.security.detach')}</span>
					</button>
				</div>
			{/each}
		</div>

		{#if providers.length > 0}
			<div class="grid gap-2.5 pt-1 sm:grid-cols-2">
				{#each providers as p (p.name)}
					{@const label = formatProviderName(p.name, p.display_name)}
					<button
						type="button"
						class="btn-secondary group min-h-11 justify-between px-4"
						disabled={busy}
						onclick={() => startAttach(p.name)}
					>
						<span class="flex items-center gap-3">
							<ProviderIcon provider={p.name} size={18} />
							<span>{t('account.security.attachWith', { provider: label })}</span>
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
	</section>

	<section class="space-y-3">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div>
				<h2 class="text-base font-semibold text-fg">{t('account.security.sessionsTitle')}</h2>
				<p class="mt-0.5 text-sm text-fg-2">{t('account.security.sessionsDesc')}</p>
			</div>
			{#if sessions.length > 0}
				<button type="button" class="btn-danger compact" disabled={busy} onclick={handleLogoutAll}>
					<LogOut size={13} aria-hidden="true" />
					<span>{t('account.security.revokeOthers')}</span>
				</button>
			{/if}
		</div>

		<div class="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface">
			{#each sessions as session (session.id)}
				<div class="flex flex-col justify-between gap-3 px-4 py-3.5 sm:flex-row sm:items-center">
					<div class="flex min-w-0 items-start gap-3">
						<span
							class="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-bg text-fg-2"
						>
							<Laptop size={14} aria-hidden="true" />
						</span>
						<div class="min-w-0 space-y-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="truncate text-sm font-medium text-fg">
									{session.user_agent || t('account.security.unknownDevice')}
								</span>
								{#if session.current}
									<StatusBadge status="active" label={t('account.security.currentBadge')} />
								{/if}
							</div>
							<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-3">
								{#if session.ip_prefix}
									<span class="mono">{t('account.security.ipPrefix', { ip: session.ip_prefix })}</span>
								{/if}
								<span title={formatDateTime(session.last_seen_at)}>
									{t('account.security.lastSeen', { time: formatRelative(session.last_seen_at) })}
								</span>
							</div>
						</div>
					</div>

					<button
						type="button"
						class="btn-secondary compact shrink-0"
						disabled={busy}
						onclick={() => handleRevokeSession(session)}
					>
						{t('account.security.revokeSession')}
					</button>
				</div>
			{/each}
		</div>
	</section>
</div>

<ConfirmDialog
	bind:open={detachOpen}
	title={t('account.security.detachTitle')}
	description={detachTarget
		? t('account.security.detachDesc', {
				provider: detachTarget.provider || detachTarget.issuer
			})
		: ''}
	confirmLabel={t('account.security.detach')}
	danger
	{busy}
	onConfirm={confirmDetach}
/>
