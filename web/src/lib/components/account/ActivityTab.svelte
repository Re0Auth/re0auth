<script lang="ts">
	import type { ActivityItem } from '#lib/api.ts';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { formatDateTime, formatRelative, t } from '#lib/i18n.ts';

	let {
		items
	}: {
		items: ActivityItem[];
	} = $props();
</script>

<div class="space-y-4">
	<div>
		<h2 class="text-base font-semibold text-fg">{t('account.activity.title')}</h2>
		<p class="mt-0.5 text-sm text-fg-2">{t('account.activity.subtitle')}</p>
	</div>

	{#if items.length === 0}
		<EmptyState
			title={t('account.activity.emptyTitle')}
			description={t('account.activity.emptyDesc')}
		/>
	{:else}
		<div class="surface-card overflow-x-auto">
			<table class="w-full text-left text-sm">
				<thead class="border-b border-border bg-bg text-xs font-medium text-fg-3">
					<tr>
						<th class="whitespace-nowrap px-4 py-2.5">{t('account.activity.colAction')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('account.activity.colTarget')}</th>
						<th class="whitespace-nowrap px-4 py-2.5">{t('account.activity.colOutcome')}</th>
						<th class="whitespace-nowrap px-4 py-2.5 text-right">{t('account.activity.colTime')}</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-border">
					{#each items as row (row.id)}
						<tr class="hover:bg-hover">
							<td class="whitespace-nowrap px-4 py-3 font-medium text-fg">
								<code class="mono text-xs">{row.action}</code>
							</td>
							<td class="px-4 py-3 text-fg-2">
								<code class="mono block max-w-[320px] truncate text-xs" title={row.target}>
									{row.target}
								</code>
							</td>
							<td class="whitespace-nowrap px-4 py-3">
								<StatusBadge status={row.outcome} />
							</td>
							<td
								class="whitespace-nowrap px-4 py-3 text-right text-xs text-fg-3"
								title={formatDateTime(row.occurred_at)}
							>
								{formatRelative(row.occurred_at)}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>
