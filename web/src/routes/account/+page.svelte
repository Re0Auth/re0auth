<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Activity,
		AlertCircle,
		AppWindow,
		CheckCircle2,
		KeyRound,
		Link,
		LogOut,
		Settings,
		ShieldCheck
	} from 'lucide-svelte';
	import {
		ApiError,
		apiGet,
		apiPostNoContent,
		authorizationsSchema,
		bindableUpstreamsSchema,
		bindingsSchema,
		codeMessage,
		errorMessage,
		fetchProviders,
		getMeCatalog,
		identitiesSchema,
		listActivity,
		listSessions,
		meSchema,
		readQuery,
		type ActivityItem,
		type Authorization,
		type BindableUpstream,
		type Binding,
		type CatalogConnectorItem,
		type Identity,
		type Me,
		type Provider,
		type SessionItem
	} from '#lib/api.ts';
	import ActivityTab from '#lib/components/account/ActivityTab.svelte';
	import AuthorizationsTab from '#lib/components/account/AuthorizationsTab.svelte';
	import BindingsTab from '#lib/components/account/BindingsTab.svelte';
	import SecurityTab from '#lib/components/account/SecurityTab.svelte';
	import SettingsTab from '#lib/components/account/SettingsTab.svelte';
	import SiteLayout from '#lib/components/layouts/SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	type TabKey = 'authorizations' | 'bindings' | 'security' | 'activity' | 'settings';

	let me = $state<Me | null>(null);
	let authorizations = $state<Authorization[]>([]);
	let bindings = $state<Binding[]>([]);
	let upstreams = $state<BindableUpstream[]>([]);
	let identities = $state<Identity[]>([]);
	let providers = $state<Provider[]>([]);
	let sessions = $state<SessionItem[]>([]);
	let activity = $state<ActivityItem[]>([]);
	let catalog = $state<CatalogConnectorItem[]>([]);
	let loading = $state(true);
	let loadError = $state('');
	let flashBanner = $state<{ kind: 'error' | 'success'; text: string } | null>(null);
	let activeTab = $state<TabKey>('authorizations');

	async function loadPortal(): Promise<void> {
		loadError = '';
		try {
			const [
				meRes,
				authRes,
				bindRes,
				upstreamRes,
				idRes,
				provRes,
				sessRes,
				actRes,
				catRes
			] = await Promise.all([
				apiGet('/api/me', meSchema),
				apiGet('/api/me/authorizations', authorizationsSchema),
				apiGet('/api/me/bindings', bindingsSchema),
				apiGet('/api/me/bindings/upstreams', bindableUpstreamsSchema).catch(() => ({
					upstreams: []
				})),
				apiGet('/api/me/identities', identitiesSchema),
				fetchProviders().catch(() => []),
				listSessions().catch(() => []),
				listActivity(50).catch(() => []),
				getMeCatalog().catch(() => ({ connectors: [] }))
			]);
			me = meRes;
			authorizations = authRes;
			bindings = bindRes;
			upstreams = upstreamRes.upstreams;
			identities = idRes;
			providers = provRes;
			sessions = sessRes;
			activity = actRes;
			catalog = catRes.connectors;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				window.location.assign(`/login?return_to=${encodeURIComponent('/account')}`);
				return;
			}
			loadError = errorMessage(err);
		} finally {
			loading = false;
		}
	}

	onMount(async () => {
		const tab = readQuery('tab') as TabKey;
		if (['authorizations', 'bindings', 'security', 'activity', 'settings'].includes(tab)) {
			activeTab = tab;
		}
		const authError = readQuery('auth_error');
		const bindError = readQuery('bind_error');
		const identityFlag = readQuery('identity');
		if (authError) {
			flashBanner = { kind: 'error', text: codeMessage(authError) };
		} else if (bindError) {
			flashBanner = { kind: 'error', text: codeMessage(bindError) };
			activeTab = 'bindings';
		} else if (identityFlag === 'attached') {
			flashBanner = { kind: 'success', text: t('account.flash.identityAttached') };
			activeTab = 'security';
		}
		if (authError || bindError || identityFlag) {
			const url = new URL(window.location.href);
			url.searchParams.delete('auth_error');
			url.searchParams.delete('bind_error');
			url.searchParams.delete('identity');
			window.history.replaceState({}, '', `${url.pathname}${url.search}`);
		}
		await loadPortal();
	});

	function selectTab(next: TabKey): void {
		activeTab = next;
		const url = new URL(window.location.href);
		url.searchParams.set('tab', next);
		window.history.replaceState({}, '', `${url.pathname}${url.search}`);
	}

	async function signOut(): Promise<void> {
		try {
			await apiPostNoContent('/api/logout');
			window.location.assign('/login?signed_out=1');
		} catch (err) {
			toast.error(errorMessage(err));
		}
	}
</script>

<svelte:head>
	<title>{t('account.title')} — {t('site.brand')}</title>
</svelte:head>

<SiteLayout>
	{#if loading}
		<div class="py-12 text-center text-sm text-fg-2">{t('common.loading')}</div>
	{:else if loadError || !me}
		<div class="banner-error" role="alert">
			<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<span>{loadError}</span>
		</div>
	{:else}
		<div class="space-y-6">
			<div class="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
				<div>
					<div class="flex flex-wrap items-center gap-2.5">
						<h1 class="text-2xl font-semibold tracking-tight text-fg">
							{me.user.display_name}
						</h1>
						{#if me.user.role === 'admin'}
							<a
								href="/admin"
								class="inline-flex items-center gap-1 rounded-md border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-xs font-medium text-link hover:opacity-85"
							>
								<ShieldCheck size={12} aria-hidden="true" />
								<span>{t('site.nav.admin')}</span>
							</a>
						{/if}
					</div>
					<p class="mt-1 text-sm text-fg-2">{t('account.subtitle')}</p>
				</div>

				<button type="button" class="btn-secondary compact self-start sm:self-auto" onclick={signOut}>
					<LogOut size={14} aria-hidden="true" />
					<span>{t('site.nav.signOut')}</span>
				</button>
			</div>

			{#if flashBanner}
				<div
					class={flashBanner.kind === 'error' ? 'banner-error' : 'banner-success'}
					role={flashBanner.kind === 'error' ? 'alert' : 'status'}
				>
					{#if flashBanner.kind === 'error'}
						<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					{:else}
						<CheckCircle2 size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
					{/if}
					<span class="flex-1">{flashBanner.text}</span>
					<button
						type="button"
						class="text-xs underline opacity-80 hover:opacity-100"
						onclick={() => (flashBanner = null)}
					>
						{t('common.close')}
					</button>
				</div>
			{/if}

			<div
				class="flex gap-1 overflow-x-auto border-b border-border"
				role="tablist"
				aria-label={t('account.title')}
			>
				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'authorizations'}
					class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {activeTab ===
					'authorizations'
						? 'border-fg text-fg'
						: 'border-transparent text-fg-2 hover:text-fg'}"
					onclick={() => selectTab('authorizations')}
				>
					<AppWindow size={14} aria-hidden="true" />
					<span>{t('account.tabs.authorizations')}</span>
					<span class="rounded-full bg-surface-2 px-1.5 py-0.5 text-xs text-fg-2">
						{authorizations.length}
					</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'bindings'}
					class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {activeTab ===
					'bindings'
						? 'border-fg text-fg'
						: 'border-transparent text-fg-2 hover:text-fg'}"
					onclick={() => selectTab('bindings')}
				>
					<Link size={14} aria-hidden="true" />
					<span>{t('account.tabs.bindings')}</span>
					<span class="rounded-full bg-surface-2 px-1.5 py-0.5 text-xs text-fg-2">
						{bindings.length}
					</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'security'}
					class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {activeTab ===
					'security'
						? 'border-fg text-fg'
						: 'border-transparent text-fg-2 hover:text-fg'}"
					onclick={() => selectTab('security')}
				>
					<KeyRound size={14} aria-hidden="true" />
					<span>{t('account.tabs.security')}</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'activity'}
					class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {activeTab ===
					'activity'
						? 'border-fg text-fg'
						: 'border-transparent text-fg-2 hover:text-fg'}"
					onclick={() => selectTab('activity')}
				>
					<Activity size={14} aria-hidden="true" />
					<span>{t('account.tabs.activity')}</span>
				</button>

				<button
					type="button"
					role="tab"
					aria-selected={activeTab === 'settings'}
					class="inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {activeTab ===
					'settings'
						? 'border-fg text-fg'
						: 'border-transparent text-fg-2 hover:text-fg'}"
					onclick={() => selectTab('settings')}
				>
					<Settings size={14} aria-hidden="true" />
					<span>{t('account.tabs.settings')}</span>
				</button>
			</div>

			<div class="pt-1">
				{#if activeTab === 'authorizations'}
					<AuthorizationsTab {authorizations} {catalog} onChanged={loadPortal} />
				{:else if activeTab === 'bindings'}
					<BindingsTab {bindings} {upstreams} onChanged={loadPortal} />
				{:else if activeTab === 'security'}
					<SecurityTab {identities} {providers} {sessions} onChanged={loadPortal} />
				{:else if activeTab === 'activity'}
					<ActivityTab items={activity} />
				{:else}
					<SettingsTab {me} onUpdated={loadPortal} />
				{/if}
			</div>
		</div>
	{/if}
</SiteLayout>
