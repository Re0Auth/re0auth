<script lang="ts">
	import { AppWindow } from 'lucide-svelte';
	import {
		apiDelete,
		describeScope,
		errorMessage,
		type Authorization,
		type CatalogConnectorItem
	} from '#lib/api.ts';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import { formatDate, t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let {
		authorizations,
		catalog,
		onChanged
	}: {
		authorizations: Authorization[];
		catalog: CatalogConnectorItem[];
		onChanged: () => Promise<void> | void;
	} = $props();

	let target = $state<Authorization | null>(null);
	let dialogOpen = $state(false);
	let busy = $state(false);

	async function handleRevoke(): Promise<void> {
		if (!target || busy) return;
		busy = true;
		try {
			await apiDelete(`/api/me/authorizations/${encodeURIComponent(target.client_id)}`);
			toast.success(t('account.auth.revokedToast', { client: target.client_name }));
			dialogOpen = false;
			target = null;
			await onChanged();
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			busy = false;
		}
	}
</script>

<div class="space-y-4">
	<div>
		<h2 class="text-base font-semibold text-fg">{t('account.auth.title')}</h2>
		<p class="mt-0.5 text-sm text-fg-2">{t('account.auth.subtitle')}</p>
	</div>

	{#if authorizations.length === 0}
		<EmptyState title={t('account.auth.emptyTitle')} description={t('account.auth.emptyDesc')} />
	{:else}
		<div class="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface">
			{#each authorizations as item (item.client_id)}
				<div class="flex flex-col justify-between gap-4 p-4 sm:flex-row sm:items-start">
					<div class="min-w-0 flex-1 space-y-2">
						<div class="flex items-center gap-2.5">
							<span
								class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-bg text-fg-2"
							>
								<AppWindow size={14} aria-hidden="true" />
							</span>
							<div class="min-w-0">
								<div class="truncate text-sm font-semibold text-fg">{item.client_name}</div>
								<div class="text-xs text-fg-3">
									{t('account.auth.grantedAt', { date: formatDate(item.created_at) })}
								</div>
							</div>
						</div>

						<div class="flex flex-wrap gap-1.5 pt-1">
							{#each item.scopes as scope (scope)}
								{@const info = describeScope(scope, catalog)}
								<span
									class="inline-flex items-center rounded-md border border-border bg-bg px-2 py-0.5 text-xs text-fg-2"
									title={scope}
								>
									{info.label}
								</span>
							{/each}
						</div>
					</div>

					<button
						type="button"
						class="btn-danger compact shrink-0"
						onclick={() => {
							target = item;
							dialogOpen = true;
						}}
					>
						{t('account.auth.revoke')}
					</button>
				</div>
			{/each}
		</div>
	{/if}
</div>

<ConfirmDialog
	bind:open={dialogOpen}
	title={target ? t('account.auth.revokeTitle', { client: target.client_name }) : ''}
	description={target ? t('account.auth.revokeDesc', { client: target.client_name }) : ''}
	confirmLabel={t('account.auth.revoke')}
	danger
	{busy}
	onConfirm={handleRevoke}
/>
