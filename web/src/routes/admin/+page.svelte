<script lang="ts">
	import { onMount } from 'svelte';
	import {
		AlertCircle,
		AppWindow,
		ArrowRight,
		Link,
		Plug,
		ScrollText,
		Users
	} from 'lucide-svelte';
	import { ApiError, adminStatsSchema, apiGet, type AdminStats } from '#lib/api.ts';
	import { t } from '#lib/i18n.ts';

	let stats = $state<AdminStats | null>(null);
	let loading = $state(true);
	let error = $state('');

	onMount(async () => {
		try {
			stats = await apiGet('/api/admin/stats', adminStatsSchema);
		} catch (cause) {
			if (cause instanceof ApiError) {
				error = cause.status === 404 ? t('admin.notConfigured') : `${cause.code}: ${cause.message}`;
			} else {
				error = t('admin.loadFailed');
			}
		} finally {
			loading = false;
		}
	});

	const cards = $derived([
		{
			key: 'users',
			href: '/admin/users',
			label: t('admin.overview.users'),
			value: stats?.users ?? 0,
			icon: Users
		},
		{
			key: 'clients',
			href: '/admin/clients',
			label: t('admin.overview.clients'),
			value: stats?.clients ?? 0,
			icon: AppWindow
		},
		{
			key: 'bindings',
			href: '/admin/bindings',
			label: t('admin.overview.activeBindings'),
			value: stats?.active_bindings ?? 0,
			icon: Link
		},
		{
			key: 'audit',
			href: '/admin/audit',
			label: t('admin.overview.auditRecords'),
			value: stats?.audit_records ?? 0,
			icon: ScrollText
		}
	]);

	const shortcuts = $derived([
		{ href: '/admin/clients', label: t('admin.nav.clients'), icon: AppWindow },
		{ href: '/admin/users', label: t('admin.nav.users'), icon: Users },
		{ href: '/admin/bindings', label: t('admin.nav.bindings'), icon: Link },
		{ href: '/admin/audit', label: t('admin.nav.audit'), icon: ScrollText },
		{ href: '/admin/connectors', label: t('admin.nav.connectors'), icon: Plug }
	]);
</script>

<div class="space-y-6">
	<div>
		<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.overview.title')}</h2>
		<p class="mt-1 text-sm text-fg-2">{t('admin.overview.subtitle')}</p>
	</div>

	{#if error}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{error}</span>
		</div>
	{:else if loading}
		<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
			{#each [1, 2, 3, 4] as item (item)}
				<div class="surface-card h-24 animate-pulse bg-surface-2/40"></div>
			{/each}
		</div>
	{:else}
		<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
			{#each cards as card (card.key)}
				{@const Icon = card.icon}
				<a
					href={card.href}
					class="surface-card group flex flex-col justify-between p-4 transition-all duration-150 hover:-translate-y-0.5 hover:border-border-strong"
				>
					<div class="flex items-center justify-between text-fg-2">
						<span class="text-xs font-medium">{card.label}</span>
						<span
							class="flex h-7 w-7 items-center justify-center rounded-lg border border-border bg-bg text-fg-3 transition-colors group-hover:text-fg"
						>
							<Icon size={14} aria-hidden="true" />
						</span>
					</div>
					<div class="mt-3 flex items-baseline justify-between">
						<span class="text-2xl font-semibold tracking-tight tabular-nums text-fg">
							{card.value}
						</span>
						<ArrowRight
							size={14}
							class="text-fg-3 opacity-0 transition-opacity group-hover:opacity-100"
							aria-hidden="true"
						/>
					</div>
				</a>
			{/each}
		</div>

		<section class="surface-card p-5">
			<h3 class="text-sm font-medium text-fg">{t('admin.overview.quickLinks')}</h3>
			<div class="mt-3 flex flex-wrap gap-2">
				{#each shortcuts as shortcut (shortcut.href)}
					{@const Icon = shortcut.icon}
					<a href={shortcut.href} class="btn-secondary compact">
						<Icon size={14} aria-hidden="true" />
						<span>{shortcut.label}</span>
					</a>
				{/each}
			</div>
		</section>
	{/if}
</div>
