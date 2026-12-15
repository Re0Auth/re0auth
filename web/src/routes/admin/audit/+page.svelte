<script lang="ts">
	import { onMount } from 'svelte';
	import { slide } from 'svelte/transition';
	import { AlertCircle, ChevronDown, ChevronRight } from 'lucide-svelte';
	import {
		ApiError,
		adminAuditPageSchema,
		apiGet,
		errorMessage,
		readQuery,
		type AdminAudit
	} from '#lib/api.ts';
	import { formatJsonDetail, formatTime, shortId } from '#lib/admin/format.ts';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';

	const quickActions = [
		'client_created',
		'user_banned',
		'binding_revoked',
		'binding_killswitch'
	] as const;

	let items = $state<AdminAudit[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state('');
	let expanded = $state<Record<string, boolean>>({});
	let requestSeq = 0;

	let actor = $state('');
	let client = $state('');
	let action = $state('');
	let tier = $state('');

	onMount(() => {
		actor = readQuery('actor');
		client = readQuery('client');
		action = readQuery('action');
		tier = readQuery('tier');
		void load(true);
	});

	function syncUrl(): void {
		const params = new URLSearchParams();
		if (actor.trim()) params.set('actor', actor.trim());
		if (client.trim()) params.set('client', client.trim());
		if (action.trim()) params.set('action', action.trim());
		if (tier) params.set('tier', tier);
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
			if (actor.trim()) params.set('actor', actor.trim());
			if (client.trim()) params.set('client', client.trim());
			if (action.trim()) params.set('action', action.trim());
			if (tier) params.set('tier', tier);
			if (!reset && cursor) params.set('cursor', cursor);
			const page = await apiGet(`/api/admin/audit?${params}`, adminAuditPageSchema);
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

	function selectQuickAction(nextAction: string): void {
		action = action === nextAction ? '' : nextAction;
		syncUrl();
		void load(true);
	}

	function resetFilter(): void {
		actor = '';
		client = '';
		action = '';
		tier = '';
		syncUrl();
		void load(true);
	}

	function toggleRow(id: string): void {
		expanded = { ...expanded, [id]: !expanded[id] };
	}
</script>

<div class="space-y-5">
	<div>
		<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.audit.title')}</h2>
		<p class="mt-1 text-sm text-fg-2">{t('admin.audit.subtitle')}</p>
	</div>

	<form class="surface-card space-y-3 p-4" onsubmit={applyFilter}>
		<div class="grid gap-3 md:grid-cols-2 xl:grid-cols-[1fr_1fr_1fr_150px_auto]">
			<div>
				<label class="mb-1 block text-xs font-medium text-fg-2" for="audit-actor">
					{t('admin.audit.actorFilter')}
				</label>
				<input id="audit-actor" class="input font-mono text-xs" bind:value={actor} />
			</div>
			<div>
				<label class="mb-1 block text-xs font-medium text-fg-2" for="audit-client">
					{t('admin.audit.clientFilter')}
				</label>
				<input id="audit-client" class="input font-mono text-xs" bind:value={client} />
			</div>
			<div>
				<label class="mb-1 block text-xs font-medium text-fg-2" for="audit-action">
					{t('admin.audit.actionFilter')}
				</label>
				<input id="audit-action" class="input font-mono text-xs" bind:value={action} />
			</div>
			<div>
				<label class="mb-1 block text-xs font-medium text-fg-2" for="audit-tier">
					{t('admin.audit.tierFilter')}
				</label>
				<select id="audit-tier" class="select" bind:value={tier}>
					<option value="">{t('common.all')}</option>
					<option value="fact">{t('status.fact')}</option>
					<option value="telemetry">{t('status.telemetry')}</option>
				</select>
			</div>
			<div class="flex items-end gap-2">
				<button type="submit" class="btn-primary compact">
					{t('common.filter')}
				</button>
				<button type="button" class="btn-secondary compact" onclick={resetFilter}>
					{t('common.reset')}
				</button>
			</div>
		</div>

		<div class="flex flex-wrap items-center gap-1.5">
			{#each quickActions as chip (chip)}
				<button
					type="button"
					class="rounded-md border px-2 py-0.5 font-mono text-xs transition-colors {action ===
					chip
						? 'border-accent bg-accent/12 font-medium text-accent'
						: 'border-border bg-bg text-fg-2 hover:border-border-strong'}"
					onclick={() => selectQuickAction(chip)}
				>
					{chip}
				</button>
			{/each}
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
		<EmptyState title={t('admin.audit.empty')} />
	{:else}
		<div class="surface-card overflow-x-auto">
			<table class="w-full border-collapse text-left text-sm">
				<thead class="border-b border-border bg-surface-2/50 text-xs font-medium text-fg-2">
					<tr>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.time')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.action')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.outcome')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.severity')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.actor')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('admin.audit.target')}</th>
						<th class="whitespace-nowrap px-4 py-2.5 text-right">{t('admin.audit.rawDetail')}</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border/70">
					{#each items as entry (entry.id)}
						{@const targetValue = entry.target || entry.client_id}
						<tr class="transition-colors hover:bg-hover/40">
							<td class="whitespace-nowrap px-4 py-3 text-xs text-fg-2">
								{formatTime(entry.occurred_at)}
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<div class="flex items-center gap-2">
									<code class="font-mono text-xs font-medium text-fg">
										{entry.action}
									</code>
									<StatusBadge status={entry.tier} />
								</div>
								{#if entry.request_id}
									<div class="mt-1 flex items-center gap-1 font-mono text-[11px] text-fg-3">
										<span title={entry.request_id}>
											{t('admin.audit.requestId')}: {shortId(entry.request_id, 8, 4)}
										</span>
										<CopyButton value={entry.request_id} iconOnly />
									</div>
								{/if}
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={entry.outcome} />
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={entry.severity} />
							</td>
							<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-fg-2">
								{#if entry.actor_user_id}
									<div class="flex items-center gap-1">
										<span title={entry.actor_user_id}>{shortId(entry.actor_user_id)}</span>
										<CopyButton value={entry.actor_user_id} iconOnly />
									</div>
								{:else}
									<span>{t('common.none')}</span>
								{/if}
							</td>
							<td class="whitespace-nowrap px-4 py-3 font-mono text-xs text-fg-2">
								{#if targetValue}
									<div class="flex items-center gap-1">
										<span class="max-w-52 truncate" title={targetValue}>{targetValue}</span>
										<CopyButton value={targetValue} iconOnly />
									</div>
								{:else}
									<span>{t('common.none')}</span>
								{/if}
							</td>
							<td class="whitespace-nowrap px-4 py-3 text-right">
								<button
									type="button"
									class="btn-secondary compact"
									onclick={() => toggleRow(entry.id)}
								>
									{#if expanded[entry.id]}
										<ChevronDown size={13} aria-hidden="true" />
										<span>{t('common.hideDetails')}</span>
									{:else}
										<ChevronRight size={13} aria-hidden="true" />
										<span>{t('common.viewDetails')}</span>
									{/if}
								</button>
							</td>
						</tr>
						{#if expanded[entry.id]}
							<tr class="bg-surface-2/40">
								<td colspan="7" class="p-0">
									<div transition:slide={{ duration: 170 }} class="space-y-2 px-4 py-3">
										{#if entry.request_id}
											<div class="flex items-center gap-2 font-mono text-xs text-fg-2">
												<span>{t('admin.audit.requestId')}: {entry.request_id}</span>
												<CopyButton value={entry.request_id} iconOnly />
											</div>
										{/if}
										<pre
											class="overflow-x-auto rounded-lg border border-border bg-bg p-3 font-mono text-xs text-fg-2"
										>{formatJsonDetail(entry.detail)}</pre>
									</div>
								</td>
							</tr>
						{/if}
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
