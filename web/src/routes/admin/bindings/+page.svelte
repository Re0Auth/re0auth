<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle, ShieldAlert, Trash2 } from 'lucide-svelte';
	import {
		ApiError,
		adminBindingPageSchema,
		apiDelete,
		apiGet,
		errorMessage,
		readQuery,
		triggerKillswitch,
		type AdminBinding
	} from '#lib/api.ts';
	import { formatTime, shortId } from '#lib/admin/format.ts';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	const statuses = ['pending', 'active', 'needs_reauth', 'revoked'] as const;

	let items = $state<AdminBinding[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state('');
	let requestSeq = 0;

	let user = $state('');
	let upstream = $state('');
	let status = $state('');

	let busyId = $state('');
	let revokeTarget = $state<AdminBinding | null>(null);
	let revokeOpen = $state(false);

	let killswitchOpen = $state(false);
	let killswitchBusy = $state(false);

	const killswitchScope = $derived(
		user.trim()
			? t('admin.bindings.killswitchScopeUser', { user: user.trim() })
			: t('admin.bindings.killswitchScopeAll')
	);

	onMount(() => {
		user = readQuery('user');
		upstream = readQuery('upstream');
		status = readQuery('status');
		void load(true);
	});

	function syncUrl(): void {
		const params = new URLSearchParams();
		if (user.trim()) params.set('user', user.trim());
		if (upstream.trim()) params.set('upstream', upstream.trim());
		if (status) params.set('status', status);
		const qs = params.toString();
		const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
		window.history.replaceState(null, '', nextUrl);
	}

	async function load(reset: boolean): Promise<void> {
		const seq = ++requestSeq;
		error = '';
		if (reset) {
			loading = true;
			cursor = null;
		} else {
			loadingMore = true;
		}
		try {
			const params = new URLSearchParams({ limit: '50' });
			if (user.trim()) params.set('user', user.trim());
			if (upstream.trim()) params.set('upstream', upstream.trim());
			if (status) params.set('status', status);
			if (!reset && cursor) params.set('cursor', cursor);
			const page = await apiGet(`/api/admin/bindings?${params}`, adminBindingPageSchema);
			if (seq !== requestSeq) return;
			items = reset ? page.items : [...items, ...page.items];
			cursor = page.next_cursor;
		} catch (cause) {
			if (seq !== requestSeq) return;
			error = describe(cause);
		} finally {
			if (seq === requestSeq) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	function describe(cause: unknown): string {
		if (cause instanceof ApiError) {
			if (cause.status === 404) return t('admin.notConfigured');
			if (cause.status === 403) return t('admin.forbiddenBody');
			return errorMessage(cause);
		}
		return t('admin.loadFailed');
	}

	function applyFilter(event: SubmitEvent): void {
		event.preventDefault();
		syncUrl();
		void load(true);
	}

	function resetFilter(): void {
		user = '';
		upstream = '';
		status = '';
		syncUrl();
		void load(true);
	}

	function askRevoke(binding: AdminBinding): void {
		revokeTarget = binding;
		revokeOpen = true;
	}

	async function confirmRevoke(): Promise<void> {
		if (!revokeTarget) return;
		const target = revokeTarget;
		busyId = target.id;
		error = '';
		try {
			await apiDelete(`/api/admin/bindings/${target.id}`);
			items = items.map((item) =>
				item.id === target.id ? { ...item, status: 'revoked' } : item
			);
			revokeOpen = false;
			toast.success(t('admin.bindings.revoked'));
		} catch (cause) {
			const msg = describe(cause);
			error = msg;
			toast.error(msg);
		} finally {
			busyId = '';
		}
	}

	async function runKillswitch(): Promise<void> {
		killswitchBusy = true;
		error = '';
		try {
			const result = await triggerKillswitch(user.trim() || undefined);
			killswitchOpen = false;
			toast.success(
				t('admin.bindings.killswitchDone', {
					revoked: result.revoked,
					queued: result.queued
				})
			);
			await load(true);
		} catch (cause) {
			const msg = describe(cause);
			error = msg;
			toast.error(msg);
		} finally {
			killswitchBusy = false;
		}
	}
</script>

<div class="space-y-5">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.bindings.title')}</h2>
			<p class="mt-1 text-sm text-fg-2">{t('admin.bindings.subtitle')}</p>
		</div>
		<button
			type="button"
			class="btn-danger compact"
			onclick={() => (killswitchOpen = true)}
		>
			<ShieldAlert size={14} aria-hidden="true" />
			<span>{t('admin.bindings.killswitch')}</span>
		</button>
	</div>

	<form class="surface-card grid gap-3 p-4 md:grid-cols-2 xl:grid-cols-[1fr_1fr_160px_auto]" onsubmit={applyFilter}>
		<div>
			<label class="mb-1 block text-xs font-medium text-fg-2" for="bind-user">
				{t('admin.bindings.userFilter')}
			</label>
			<input id="bind-user" class="input font-mono text-xs" bind:value={user} />
		</div>
		<div>
			<label class="mb-1 block text-xs font-medium text-fg-2" for="bind-upstream">
				{t('admin.bindings.upstreamFilter')}
			</label>
			<input id="bind-upstream" class="input" bind:value={upstream} />
		</div>
		<div>
			<label class="mb-1 block text-xs font-medium text-fg-2" for="bind-status">
				{t('admin.bindings.statusFilter')}
			</label>
			<select id="bind-status" class="select" bind:value={status}>
				<option value="">{t('common.all')}</option>
				{#each statuses as value (value)}
					<option {value}>{t(`status.${value}`)}</option>
				{/each}
			</select>
		</div>
		<div class="flex items-end gap-2">
			<button type="submit" class="btn-primary compact flex-1">
				{t('common.filter')}
			</button>
			<button type="button" class="btn-secondary compact" onclick={resetFilter}>
				{t('common.reset')}
			</button>
		</div>
	</form>

	{#if error}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{/if}

	{#if loading}
		<div class="space-y-3">
			{#each [1, 2, 3] as item (item)}
				<div class="surface-card h-16 animate-pulse bg-surface-2/40"></div>
			{/each}
		</div>
	{:else if items.length === 0}
		<EmptyState title={t('admin.bindings.empty')} />
	{:else}
		<div class="surface-card overflow-x-auto">
			<table class="w-full border-collapse text-left text-sm">
				<thead class="border-b border-border bg-surface-2/50 text-xs font-medium text-fg-2">
					<tr>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.bindings.upstreamFilter')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.bindings.userFilter')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.bindings.upstreamUser')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.bindings.statusFilter')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.bindings.updatedAt')}</th>
						<th class="whitespace-nowrap px-4 py-2.5 text-right">{t('common.revoke')}</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border/70">
					{#each items as binding (binding.id)}
						<tr class="transition-colors hover:bg-hover/40">
							<td class="whitespace-nowrap px-4 py-3">
								<span class="font-medium text-fg">{binding.connector}</span>
								{#if binding.last_error_code}
									<p class="mt-0.5 font-mono text-[11px] text-danger">
										{t('admin.bindings.lastError')}: {binding.last_error_code}
									</p>
								{/if}
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<div class="flex items-center gap-1 font-mono text-xs text-fg-2">
									<span title={binding.user_id}>{shortId(binding.user_id)}</span>
									<CopyButton value={binding.user_id} iconOnly />
								</div>
							</td>
							<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-fg-2">
								{binding.upstream_user_id ?? t('common.none')}
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={binding.status} />
							</td>
							<td class="whitespace-nowrap px-4 py-3 text-xs text-fg-2">
								{formatTime(binding.updated_at)}
							</td>
							<td class="whitespace-nowrap px-4 py-3 text-right">
								<button
									type="button"
									class="btn-danger compact"
									disabled={busyId === binding.id || binding.status === 'revoked'}
									onclick={() => askRevoke(binding)}
								>
									<Trash2 size={13} aria-hidden="true" />
									<span>{t('common.revoke')}</span>
								</button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		{#if cursor}
			<div class="flex justify-center">
				<button
					type="button"
					class="btn-secondary compact"
					disabled={loadingMore}
					onclick={() => load(false)}
				>
					{loadingMore ? t('common.loading') : t('common.loadMore')}
				</button>
			</div>
		{/if}
	{/if}
</div>

<ConfirmDialog
	bind:open={revokeOpen}
	title={t('common.revoke')}
	description={revokeTarget ? `${revokeTarget.connector} (${revokeTarget.user_id})` : ''}
	confirmLabel={t('common.revoke')}
	danger={true}
	busy={busyId !== ''}
	onConfirm={confirmRevoke}
/>

<ConfirmDialog
	bind:open={killswitchOpen}
	title={t('admin.bindings.killswitchTitle')}
	description={t('admin.bindings.killswitchDesc')}
	confirmLabel={t('admin.bindings.killswitch')}
	danger={true}
	busy={killswitchBusy}
	onConfirm={runKillswitch}
>
	{#snippet extra()}
		<div class="rounded-lg border border-danger/25 bg-danger/8 px-3 py-2 text-xs text-danger">
			{killswitchScope}
		</div>
	{/snippet}
</ConfirmDialog>
