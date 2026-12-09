<script lang="ts">
	import { Edit3, ExternalLink, Key, Plus, RefreshCw, Star, Trash2 } from 'lucide-svelte';
	import {
		apiDeleteJson,
		apiPost,
		bindingRevocationSchema,
		bindingStartSchema,
		errorMessage,
		tokenBindingSchema,
		updateBindingMeta,
		type BindableUpstream,
		type Binding
	} from '#lib/api.ts';
	import Modal from '#lib/components/admin/Modal.svelte';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { formatDateTime, formatRelative, t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let {
		bindings,
		upstreams,
		onChanged
	}: {
		bindings: Binding[];
		upstreams: BindableUpstream[];
		onChanged: () => Promise<void> | void;
	} = $props();

	let busyId = $state('');
	let unbindTarget = $state<Binding | null>(null);
	let unbindOpen = $state(false);
	let unbindAllOpen = $state(false);
	let tokenUpstream = $state<BindableUpstream | null>(null);
	let tokenDialogOpen = $state(false);
	let tokenValue = $state('');
	let labelTarget = $state<Binding | null>(null);
	let labelDialogOpen = $state(false);
	let labelValue = $state('');

	const grouped = $derived.by(() => {
		const map = new Map<string, { upstream: BindableUpstream; items: Binding[] }>();
		for (const u of upstreams) {
			map.set(u.id, { upstream: u, items: [] });
		}
		for (const b of bindings) {
			const entry = map.get(b.connector);
			if (entry) {
				entry.items.push(b);
			} else {
				map.set(b.connector, {
					upstream: {
						id: b.connector,
						display_name: b.connector,
						oauth: false,
						token: false,
						token_guide: null
					},
					items: [b]
				});
			}
		}
		return Array.from(map.values());
	});

	async function startOAuth(upstreamId: string): Promise<void> {
		busyId = `oauth:${upstreamId}`;
		try {
			const res = await apiPost(
				'/api/me/bindings/begin',
				{ upstream: upstreamId, return_to: '/account?tab=bindings' },
				bindingStartSchema
			);
			window.location.assign(res.authorization_url);
		} catch (err) {
			toast.error(errorMessage(err));
			busyId = '';
		}
	}

	async function submitToken(): Promise<void> {
		if (!tokenUpstream || !tokenValue.trim() || busyId) return;
		busyId = 'token';
		try {
			await apiPost(
				'/api/me/bindings/token',
				{ upstream: tokenUpstream.id, token: tokenValue.trim() },
				tokenBindingSchema
			);
			tokenDialogOpen = false;
			tokenValue = '';
			await onChanged();
			toast.success(t('account.bindings.metaUpdated'));
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busyId = '';
		}
	}

	async function setDefault(binding: Binding): Promise<void> {
		if (busyId) return;
		busyId = binding.id;
		try {
			await updateBindingMeta(binding.id, { is_default: true });
			await onChanged();
			toast.success(t('account.bindings.metaUpdated'));
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busyId = '';
		}
	}

	async function saveLabel(): Promise<void> {
		if (!labelTarget || busyId) return;
		busyId = labelTarget.id;
		try {
			await updateBindingMeta(labelTarget.id, { account_label: labelValue.trim() });
			labelDialogOpen = false;
			await onChanged();
			toast.success(t('account.bindings.metaUpdated'));
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busyId = '';
		}
	}

	async function confirmUnbind(): Promise<void> {
		if (!unbindTarget || busyId) return;
		busyId = unbindTarget.id;
		try {
			const summary = await apiDeleteJson(
				`/api/me/bindings/${encodeURIComponent(unbindTarget.id)}`,
				bindingRevocationSchema
			);
			unbindOpen = false;
			unbindTarget = null;
			await onChanged();
			const queuedText =
				summary.queued > 0
					? t('account.bindings.revokeQueuedSuffix', { count: summary.queued })
					: '';
			toast.success(
				t('account.bindings.revokeSummary', { revoked: summary.revoked, queued: queuedText })
			);
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busyId = '';
		}
	}

	async function confirmUnbindAll(): Promise<void> {
		if (busyId) return;
		busyId = 'all';
		try {
			const summary = await apiDeleteJson('/api/me/bindings', bindingRevocationSchema);
			unbindAllOpen = false;
			await onChanged();
			const queuedText =
				summary.queued > 0
					? t('account.bindings.revokeQueuedSuffix', { count: summary.queued })
					: '';
			toast.success(
				t('account.bindings.revokeSummary', { revoked: summary.revoked, queued: queuedText })
			);
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busyId = '';
		}
	}
</script>

<div class="space-y-4">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h2 class="text-base font-semibold text-fg">{t('account.bindings.title')}</h2>
			<p class="mt-0.5 text-sm text-fg-2">{t('account.bindings.subtitle')}</p>
		</div>
		{#if bindings.length > 0}
			<button
				type="button"
				class="btn-danger compact"
				onclick={() => (unbindAllOpen = true)}
			>
				{t('account.bindings.unbindAll')}
			</button>
		{/if}
	</div>

	{#if grouped.length === 0}
		<EmptyState title={t('account.bindings.emptyTitle')} description={t('account.bindings.emptyDesc')} />
	{:else}
		<div class="grid gap-4">
			{#each grouped as group (group.upstream.id)}
				<div class="surface-card overflow-hidden">
					<div class="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-bg px-4 py-3">
						<div>
							<h3 class="text-sm font-semibold text-fg">
								{group.upstream.display_name || group.upstream.id}
							</h3>
							<p class="mono text-xs text-fg-3">{group.upstream.id}</p>
						</div>
						<div class="flex flex-wrap items-center gap-2">
							{#if group.upstream.oauth}
								<button
									type="button"
									class="btn-secondary compact"
									disabled={busyId !== ''}
									onclick={() => startOAuth(group.upstream.id)}
								>
									<Plus size={13} aria-hidden="true" />
									<span>{t('account.bindings.addOAuth')}</span>
								</button>
							{/if}
							{#if group.upstream.token}
								<button
									type="button"
									class="btn-secondary compact"
									disabled={busyId !== ''}
									onclick={() => {
										tokenUpstream = group.upstream;
										tokenValue = '';
										tokenDialogOpen = true;
									}}
								>
									<Key size={13} aria-hidden="true" />
									<span>{t('account.bindings.addToken')}</span>
								</button>
							{/if}
						</div>
					</div>

					{#if group.items.length === 0}
						<div class="px-4 py-5 text-sm text-fg-3">{t('account.bindings.emptyTitle')}</div>
					{:else}
						<div class="divide-y divide-border">
							{#each group.items as item (item.id)}
								<div class="flex flex-col justify-between gap-3 px-4 py-3.5 sm:flex-row sm:items-center">
									<div class="min-w-0 space-y-1">
										<div class="flex flex-wrap items-center gap-2">
											<span class="text-sm font-medium text-fg">
												{item.upstream_display_name || item.upstream_user_id}
											</span>
											{#if item.account_label}
												<span class="rounded-md border border-border bg-surface-2 px-1.5 py-0.5 text-xs text-fg-2">
													{item.account_label}
												</span>
											{/if}
											{#if item.is_default}
												<span class="inline-flex items-center gap-1 rounded-md border border-blue-500/30 bg-blue-500/10 px-1.5 py-0.5 text-xs font-medium text-link">
													<Star size={11} aria-hidden="true" />
													{t('account.bindings.defaultBadge')}
												</span>
											{/if}
											<StatusBadge status={item.status} />
										</div>

										<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-3">
											<span class="mono">{item.upstream_user_id}</span>
											{#if item.last_refreshed_at}
												<span title={formatDateTime(item.last_refreshed_at)}>
													{t('account.bindings.lastSync', {
														time: formatRelative(item.last_refreshed_at)
													})}
												</span>
											{/if}
											{#if item.last_error_code}
												<span class="text-danger">
													{t('account.bindings.refreshError', { code: item.last_error_code })}
												</span>
											{/if}
										</div>
									</div>

									<div class="flex flex-wrap items-center gap-1.5">
										{#if item.status === 'needs_reauth' && group.upstream.oauth}
											<button
												type="button"
												class="btn-primary compact"
												disabled={busyId !== ''}
												onclick={() => startOAuth(group.upstream.id)}
											>
												<RefreshCw size={13} aria-hidden="true" />
												<span>{t('account.bindings.reauth')}</span>
											</button>
										{/if}
										{#if !item.is_default && item.status === 'active'}
											<button
												type="button"
												class="btn-secondary compact"
												disabled={busyId !== ''}
												onclick={() => setDefault(item)}
											>
												<Star size={13} aria-hidden="true" />
												<span>{t('account.bindings.setDefault')}</span>
											</button>
										{/if}
										<button
											type="button"
											class="btn-secondary compact"
											disabled={busyId !== ''}
											onclick={() => {
												labelTarget = item;
												labelValue = item.account_label;
												labelDialogOpen = true;
											}}
										>
											<Edit3 size={13} aria-hidden="true" />
											<span>{t('account.bindings.editLabel')}</span>
										</button>
										<button
											type="button"
											class="btn-danger compact"
											disabled={busyId !== ''}
											onclick={() => {
												unbindTarget = item;
												unbindOpen = true;
											}}
										>
											<Trash2 size={13} aria-hidden="true" />
											<span>{t('account.bindings.unbind')}</span>
										</button>
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</div>

<Modal
	bind:open={tokenDialogOpen}
	title={tokenUpstream
		? t('account.bindings.tokenDialogTitle', {
				name: tokenUpstream.display_name || tokenUpstream.id
			})
		: ''}
>
	<form
		class="space-y-4"
		onsubmit={(e) => {
			e.preventDefault();
			submitToken();
		}}
	>
		{#if tokenUpstream?.token_guide}
			<div class="rounded-lg border border-border bg-bg p-3 text-xs leading-relaxed text-fg-2">
				<div class="mb-1 font-medium text-fg">{t('account.bindings.tokenGuideTitle')}</div>
				<p>{tokenUpstream.token_guide}</p>
			</div>
		{/if}
		<div>
			<label class="mb-1.5 block text-sm font-medium text-fg" for="token-bind-input">
				{t('account.bindings.tokenLabel')}
			</label>
			<input
				id="token-bind-input"
				type="password"
				class="input mono"
				autocomplete="off"
				required
				placeholder={t('consent.tokenPlaceholder')}
				bind:value={tokenValue}
			/>
		</div>
		<div class="flex justify-end gap-2">
			<button
				type="button"
				class="btn-secondary compact"
				disabled={busyId === 'token'}
				onclick={() => (tokenDialogOpen = false)}
			>
				{t('common.cancel')}
			</button>
			<button
				type="submit"
				class="btn-primary compact"
				disabled={busyId === 'token' || !tokenValue.trim()}
			>
				{busyId === 'token' ? t('common.submitting') : t('consent.tokenSubmit')}
			</button>
		</div>
	</form>
</Modal>

<Modal bind:open={labelDialogOpen} title={t('account.bindings.editLabel')}>
	<form
		class="space-y-4"
		onsubmit={(e) => {
			e.preventDefault();
			saveLabel();
		}}
	>
		<input
			type="text"
			class="input"
			maxlength={64}
			placeholder={t('account.bindings.labelPlaceholder')}
			bind:value={labelValue}
		/>
		<div class="flex justify-end gap-2">
			<button
				type="button"
				class="btn-secondary compact"
				onclick={() => (labelDialogOpen = false)}
			>
				{t('common.cancel')}
			</button>
			<button type="submit" class="btn-primary compact" disabled={busyId !== ''}>
				{busyId !== '' ? t('common.saving') : t('common.save')}
			</button>
		</div>
	</form>
</Modal>

<ConfirmDialog
	bind:open={unbindOpen}
	title={t('account.bindings.unbindTitle')}
	description={unbindTarget
		? t('account.bindings.unbindDesc', {
				name:
					unbindTarget.account_label ||
					unbindTarget.upstream_display_name ||
					unbindTarget.upstream_user_id
			})
		: ''}
	confirmLabel={t('account.bindings.unbind')}
	danger
	busy={busyId !== ''}
	onConfirm={confirmUnbind}
/>

<ConfirmDialog
	bind:open={unbindAllOpen}
	title={t('account.bindings.unbindAllTitle')}
	description={t('account.bindings.unbindAllDesc', { count: bindings.length })}
	confirmLabel={t('account.bindings.unbindAll')}
	danger
	busy={busyId === 'all'}
	onConfirm={confirmUnbindAll}
/>
