<script lang="ts">
	import { getContext, onMount } from 'svelte';
	import { AlertCircle, Link, ScrollText } from 'lucide-svelte';
	import {
		ApiError,
		adminUserPageSchema,
		adminUserSchema,
		apiGet,
		apiPatch,
		errorMessage,
		type AdminUser,
		type Me
	} from '#lib/api.ts';
	import { formatTime, shortId } from '#lib/admin/format.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	const getAdminMe = getContext<(() => Me | null) | undefined>('admin-me');

	let items = $state<AdminUser[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state('');
	let busyId = $state('');

	const selfId = $derived(getAdminMe?.()?.user.id ?? null);
	const activeAdminCount = $derived(
		items.filter((u) => u.role === 'admin' && u.status === 'active').length
	);

	onMount(() => {
		void load(true);
	});

	async function load(reset: boolean): Promise<void> {
		error = '';
		if (reset) {
			loading = true;
			cursor = null;
		} else {
			loadingMore = true;
		}
		try {
			const params = new URLSearchParams({ limit: '50' });
			if (!reset && cursor) params.set('cursor', cursor);
			const page = await apiGet(`/api/admin/users?${params}`, adminUserPageSchema);
			items = reset ? page.items : [...items, ...page.items];
			cursor = page.next_cursor;
		} catch (cause) {
			error = describe(cause);
		} finally {
			loading = false;
			loadingMore = false;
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

	function isLastActiveAdmin(user: AdminUser): boolean {
		return user.role === 'admin' && user.status === 'active' && activeAdminCount <= 1;
	}

	async function patchUser(
		user: AdminUser,
		body: { role?: 'user' | 'admin'; status?: 'active' | 'banned' }
	): Promise<void> {
		busyId = user.id;
		error = '';
		try {
			const updated = await apiPatch(`/api/admin/users/${user.id}`, body, adminUserSchema);
			items = items.map((item) => (item.id === updated.id ? updated : item));
			toast.success(t('admin.users.updated'));
		} catch (cause) {
			const msg = describe(cause);
			error = msg;
			toast.error(msg);
		} finally {
			busyId = '';
		}
	}
</script>

<div class="space-y-5">
	<div>
		<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.users.title')}</h2>
		<p class="mt-1 text-sm text-fg-2">{t('admin.users.subtitle')}</p>
	</div>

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
		<EmptyState title={t('admin.users.empty')} />
	{:else}
		<div class="surface-card overflow-x-auto">
			<table class="w-full border-collapse text-left text-sm">
				<thead class="border-b border-border bg-surface-2/50 text-xs font-medium text-fg-2">
					<tr>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.users.member')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.users.role')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.users.status')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.users.createdAt')}</th>
						<th class="whitespace-nowrap px-4 py-2.5 text-right">{t('common.viewDetails')}</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border/70">
					{#each items as user (user.id)}
						{@const isSelf = selfId === user.id}
						{@const guardLastAdmin = isLastActiveAdmin(user)}
						{@const cannotDemoteOrBan = isSelf || guardLastAdmin}
						<tr class="transition-colors hover:bg-hover/40">
							<td class="whitespace-nowrap px-4 py-3">
								<div class="flex items-center gap-2">
									<span class="font-medium text-fg">{user.display_name}</span>
									{#if isSelf}
										<span
											class="shrink-0 whitespace-nowrap rounded-md border border-accent/30 bg-accent/10 px-1.5 py-0.5 text-[11px] font-medium text-accent"
										>
											{t('admin.users.selfBadge')}
										</span>
									{/if}
								</div>
								<div class="mt-1 flex items-center gap-1 font-mono text-xs text-fg-3">
									<span title={user.id}>{shortId(user.id)}</span>
									<CopyButton value={user.id} iconOnly />
								</div>
							</td>

							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={user.role} />
							</td>

							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={user.status} />
							</td>

							<td class="whitespace-nowrap px-4 py-3 text-xs text-fg-2">
								{formatTime(user.created_at)}
							</td>

							<td class="whitespace-nowrap px-4 py-3">
								<div class="flex items-center justify-end gap-1.5">
									<a
										class="btn-secondary compact"
										href={`/admin/bindings?user=${encodeURIComponent(user.id)}`}
									>
										<Link size={12} aria-hidden="true" />
										<span>{t('admin.users.viewBindings')}</span>
									</a>
									<a
										class="btn-secondary compact"
										href={`/admin/audit?actor=${encodeURIComponent(user.id)}`}
									>
										<ScrollText size={12} aria-hidden="true" />
										<span>{t('admin.users.viewAudit')}</span>
									</a>

									{#if user.role === 'admin'}
										<button
											type="button"
											class="btn-secondary compact"
											disabled={busyId === user.id || cannotDemoteOrBan}
											title={guardLastAdmin ? t('admin.users.lastAdminGuard') : undefined}
											onclick={() => patchUser(user, { role: 'user' })}
										>
											{t('admin.users.demote')}
										</button>
									{:else}
										<button
											type="button"
											class="btn-secondary compact"
											disabled={busyId === user.id}
											onclick={() => patchUser(user, { role: 'admin' })}
										>
											{t('admin.users.promote')}
										</button>
									{/if}

									{#if user.status === 'banned'}
										<button
											type="button"
											class="btn-secondary compact"
											disabled={busyId === user.id}
											onclick={() => patchUser(user, { status: 'active' })}
										>
											{t('admin.users.unban')}
										</button>
									{:else}
										<button
											type="button"
											class="btn-danger compact"
											disabled={busyId === user.id || cannotDemoteOrBan}
											title={guardLastAdmin ? t('admin.users.lastAdminGuard') : undefined}
											onclick={() => patchUser(user, { status: 'banned' })}
										>
											{t('admin.users.ban')}
										</button>
									{/if}
								</div>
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
