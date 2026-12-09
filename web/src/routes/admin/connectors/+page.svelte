<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle, Plug } from 'lucide-svelte';
	import {
		ApiError,
		adminConnectorPageSchema,
		apiGet,
		errorMessage,
		type AdminConnector
	} from '#lib/api.ts';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';

	let items = $state<AdminConnector[]>([]);
	let loading = $state(true);
	let error = $state('');

	onMount(async () => {
		try {
			const page = await apiGet('/api/admin/connectors', adminConnectorPageSchema);
			items = page.items;
		} catch (cause) {
			if (cause instanceof ApiError) {
				error =
					cause.status === 404
						? t('admin.notConfigured')
						: cause.status === 403
							? t('admin.forbiddenBody')
							: errorMessage(cause);
			} else {
				error = t('admin.loadFailed');
			}
		} finally {
			loading = false;
		}
	});
</script>

<div class="space-y-5">
	<div>
		<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.connectors.title')}</h2>
		<p class="mt-1 text-sm text-fg-2">{t('admin.connectors.subtitle')}</p>
	</div>

	{#if error}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{:else if loading}
		<div class="space-y-3">
			{#each [1, 2] as item (item)}
				<div class="surface-card h-36 animate-pulse bg-surface-2/40"></div>
			{/each}
		</div>
	{:else if items.length === 0}
		<EmptyState title={t('admin.connectors.empty')} />
	{:else}
		<div class="space-y-4">
			{#each items as connector (connector.id)}
				<section class="surface-card overflow-hidden">
					<div class="flex flex-wrap items-start justify-between gap-3 border-b border-border p-4">
						<div class="flex items-start gap-3">
							<div
								class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-surface-2 text-fg-2"
							>
								<Plug size={16} aria-hidden="true" />
							</div>
							<div>
								<div class="flex flex-wrap items-center gap-2">
									<h3 class="text-sm font-semibold text-fg">
										{connector.display_name || connector.name}
									</h3>
									<code
										class="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-fg-2"
									>
										{connector.name}
									</code>
								</div>
								<p class="mt-1 font-mono text-xs text-fg-3">
									{t('admin.connectors.baseUrl')}: {connector.base_url}
								</p>
							</div>
						</div>

						<div class="flex flex-wrap items-center gap-1.5">
							{#if connector.allow_private_net}
								<StatusBadge status="warn" label={t('admin.connectors.privateNet')} />
							{/if}
							{#if connector.allow_link_local_metadata}
								<StatusBadge status="high" label={t('admin.connectors.metadataAccess')} />
							{/if}
						</div>
					</div>

					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-sm">
							<thead
								class="border-b border-border/70 bg-surface-2/40 text-xs font-medium text-fg-2"
							>
								<tr>
									<th class="px-4 py-2">{t('admin.connectors.resource')}</th>
									<th class="px-4 py-2">{t('admin.connectors.method')}</th>
									<th class="px-4 py-2">{t('admin.connectors.path')}</th>
									<th class="px-4 py-2">{t('admin.connectors.scope')}</th>
									<th class="px-4 py-2 text-right">{t('admin.connectors.resources')}</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border/60">
								{#each connector.resources as resource (`${resource.name}:${resource.method}:${resource.path}`)}
									<tr class="hover:bg-hover/40">
										<td class="px-4 py-2.5 font-medium text-fg">{resource.name}</td>
										<td class="px-4 py-2.5">
											<code
												class="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-xs text-fg"
											>
												{resource.method}
											</code>
										</td>
										<td class="px-4 py-2.5 font-mono text-xs text-fg-2">
											{resource.path}
										</td>
										<td class="px-4 py-2.5 font-mono text-xs text-fg-2">
											{resource.scope}
										</td>
										<td class="px-4 py-2.5 text-right">
											<StatusBadge
												status={resource.idempotent ? 'info' : 'warn'}
												label={resource.idempotent
													? t('admin.connectors.idempotent')
													: t('admin.connectors.nonIdempotent')}
											/>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</section>
			{/each}
		</div>
	{/if}
</div>
