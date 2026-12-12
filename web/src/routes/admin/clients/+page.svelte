<script lang="ts">
	import { onMount } from 'svelte';
	import { AlertCircle, ExternalLink, KeyRound, Pencil, Plus, X } from 'lucide-svelte';
	import {
		ApiError,
		adminClientPageSchema,
		adminClientSchema,
		adminConnectorPageSchema,
		apiGet,
		apiPatch,
		apiPost,
		createdClientSchema,
		errorMessage,
		rotatedSecretSchema,
		type AdminClient,
		type AdminConnector
	} from '#lib/api.ts';
	import { formatTime } from '#lib/admin/format.ts';
	import Modal from '#lib/components/admin/Modal.svelte';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import EmptyState from '#lib/components/ui/EmptyState.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	const oidcScopes = ['openid', 'profile', 'offline_access'] as const;
	const statuses = ['pending', 'approved', 'suspended', 'revoked'] as const;

	let items = $state<AdminClient[]>([]);
	let connectors = $state<AdminConnector[]>([]);
	let cursor = $state<string | null>(null);
	let loading = $state(true);
	let loadingMore = $state(false);
	let error = $state('');

	let formOpen = $state(false);
	let editingId = $state<string | null>(null);
	let editingName = $state('');
	let editingUpdatedAt = $state<number | null>(null);
	let saving = $state(false);
	let formError = $state('');

	let form = $state({
		name: '',
		description: '',
		homepageUrl: '',
		logoUrl: '',
		redirectUris: '',
		selectedScopes: ['openid'] as string[],
		customScope: '',
		confidential: false,
		rawAccess: false,
		status: 'approved' as string
	});

	let secretOpen = $state(false);
	let secret = $state<{ id: string; secret: string } | null>(null);

	let busyId = $state('');
	let rotateTarget = $state<AdminClient | null>(null);
	let rotateOpen = $state(false);

	const connectorScopeGroups = $derived.by(() => {
		const groups: { name: string; label: string; scopes: string[] }[] = [];
		for (const c of connectors) {
			const scopes = Array.from(new Set(c.resources.map((r) => r.scope))).sort();
			if (scopes.length > 0) {
				groups.push({ name: c.name, label: c.display_name || c.name, scopes });
			}
		}
		return groups;
	});

	const knownScopes = $derived.by(() => {
		const set = new Set<string>(oidcScopes);
		for (const g of connectorScopeGroups) {
			for (const s of g.scopes) set.add(s);
		}
		return set;
	});

	const customSelectedScopes = $derived(form.selectedScopes.filter((s) => !knownScopes.has(s)));

	$effect(() => {
		if (!secretOpen) secret = null;
	});

	onMount(() => {
		void Promise.all([load(true), loadConnectors()]);
	});

	async function loadConnectors(): Promise<void> {
		try {
			const page = await apiGet('/api/admin/connectors', adminConnectorPageSchema);
			connectors = page.items;
		} catch {
			connectors = [];
		}
	}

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
			const page = await apiGet(`/api/admin/clients?${params}`, adminClientPageSchema);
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

	function lines(text: string): string[] {
		return text
			.split('\n')
			.map((line) => line.trim())
			.filter((line) => line.length > 0);
	}

	function toggleScope(scope: string): void {
		if (form.selectedScopes.includes(scope)) {
			form.selectedScopes = form.selectedScopes.filter((s) => s !== scope);
		} else {
			form.selectedScopes = [...form.selectedScopes, scope];
		}
	}

	function addCustomScope(): void {
		const next = form.customScope.trim();
		if (!next) return;
		if (!form.selectedScopes.includes(next)) {
			form.selectedScopes = [...form.selectedScopes, next];
		}
		form.customScope = '';
	}

	function openCreate(): void {
		editingId = null;
		editingName = '';
		editingUpdatedAt = null;
		formError = '';
		form = {
			name: '',
			description: '',
			homepageUrl: '',
			logoUrl: '',
			redirectUris: '',
			selectedScopes: ['openid'],
			customScope: '',
			confidential: true,
			rawAccess: false,
			status: 'approved'
		};
		formOpen = true;
	}

	function openEdit(client: AdminClient): void {
		editingId = client.id;
		editingName = client.name;
		editingUpdatedAt = client.updated_at;
		formError = '';
		form = {
			name: client.name,
			description: client.description ?? '',
			homepageUrl: client.homepage_url ?? '',
			logoUrl: client.logo_url ?? '',
			redirectUris: client.redirect_uris.join('\n'),
			selectedScopes: [...client.allowed_scopes],
			customScope: '',
			confidential: client.has_secret,
			rawAccess: client.raw_access,
			status: client.status
		};
		formOpen = true;
	}

	async function submitForm(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		saving = true;
		formError = '';
		const redirectUris = lines(form.redirectUris);
		const allowedScopes = form.selectedScopes;
		const description = form.description.trim();
		const homepageUrl = form.homepageUrl.trim();
		const logoUrl = form.logoUrl.trim();
		try {
			if (editingId === null) {
				const created = await apiPost(
					'/api/admin/clients',
					{
						name: form.name.trim(),
						description,
						homepage_url: homepageUrl,
						logo_url: logoUrl,
						redirect_uris: redirectUris,
						allowed_scopes: allowedScopes,
						confidential: form.confidential,
						raw_access: form.rawAccess,
						status: form.status
					},
					createdClientSchema
				);
				const fullClient = await apiGet(`/api/admin/clients/${created.id}`, adminClientSchema);
				items = [fullClient, ...items];
				formOpen = false;
				toast.success(t('admin.clients.created'));
				if (created.secret) {
					secret = { id: created.id, secret: created.secret };
					secretOpen = true;
				}
			} else {
				const updated = await apiPatch(
					`/api/admin/clients/${editingId}`,
					{
						name: form.name.trim(),
						description,
						homepage_url: homepageUrl,
						logo_url: logoUrl,
						redirect_uris: redirectUris,
						allowed_scopes: allowedScopes,
						raw_access: form.rawAccess,
						status: form.status,
						expected_updated_at: editingUpdatedAt
					},
					adminClientSchema
				);
				items = items.map((item) => (item.id === updated.id ? updated : item));
				formOpen = false;
				toast.success(t('admin.clients.saved'));
			}
		} catch (cause) {
			formError = describe(cause);
		} finally {
			saving = false;
		}
	}

	function confirmRotate(client: AdminClient): void {
		rotateTarget = client;
		rotateOpen = true;
	}

	async function runRotate(): Promise<void> {
		if (!rotateTarget) return;
		const client = rotateTarget;
		busyId = client.id;
		error = '';
		try {
			const rotated = await apiPost(
				`/api/admin/clients/${client.id}/rotate-secret`,
				undefined,
				rotatedSecretSchema
			);
			rotateOpen = false;
			secret = { id: rotated.id, secret: rotated.secret };
			secretOpen = true;
			toast.success(t('admin.clients.rotated'));
		} catch (cause) {
			error = describe(cause);
			toast.error(error);
		} finally {
			busyId = '';
		}
	}
</script>

<div class="space-y-5">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h2 class="text-xl font-semibold tracking-tight text-fg">{t('admin.clients.title')}</h2>
			<p class="mt-1 text-sm text-fg-2">{t('admin.clients.subtitle')}</p>
		</div>
		<button type="button" class="btn-primary compact" onclick={openCreate}>
			<Plus size={15} aria-hidden="true" />
			<span>{t('admin.clients.new')}</span>
		</button>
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
				<div class="surface-card h-24 animate-pulse bg-surface-2/40"></div>
			{/each}
		</div>
	{:else if items.length === 0}
		<EmptyState title={t('admin.clients.empty')}>
			{#snippet action()}
				<button type="button" class="btn-primary compact" onclick={openCreate}>
					<Plus size={14} aria-hidden="true" />
					<span>{t('admin.clients.new')}</span>
				</button>
			{/snippet}
		</EmptyState>
	{:else}
		<div class="space-y-3">
			{#each items as client (client.id)}
				<div class="surface-card p-4 transition-colors hover:border-border-strong">
					<div class="flex flex-wrap items-start justify-between gap-3">
						<div class="min-w-0 flex-1">
							<div class="flex flex-wrap items-center gap-2">
								<span class="text-sm font-semibold text-fg">{client.name}</span>
								<StatusBadge status={client.status} />
								<StatusBadge
									status={client.has_secret ? 'confidential' : 'public'}
								/>
								{#if client.raw_access}
									<span
										class="rounded-md border border-border bg-surface-2 px-1.5 py-0.5 text-[11px] font-medium text-fg-2"
									>
										{t('admin.clients.rawBadge')}
									</span>
								{/if}
							</div>

							{#if client.description}
								<p class="mt-1 text-sm text-fg-2">{client.description}</p>
							{/if}

							<div class="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-fg-3">
								<span class="inline-flex items-center gap-1 font-mono">
									<span>{client.id}</span>
									<CopyButton value={client.id} iconOnly />
								</span>
								{#if client.homepage_url}
									<a
										href={client.homepage_url}
										target="_blank"
										rel="noopener noreferrer"
										class="inline-flex items-center gap-1 text-link hover:underline"
									>
										<span>{client.homepage_url}</span>
										<ExternalLink size={11} aria-hidden="true" />
									</a>
								{/if}
								<span>{formatTime(client.updated_at)}</span>
							</div>
						</div>

						<div class="flex shrink-0 items-center gap-2">
							<button
								type="button"
								class="btn-secondary compact"
								onclick={() => openEdit(client)}
							>
								<Pencil size={13} aria-hidden="true" />
								<span>{t('common.edit')}</span>
							</button>
							{#if client.has_secret}
								<button
									type="button"
									class="btn-secondary compact"
									disabled={busyId === client.id}
									onclick={() => confirmRotate(client)}
								>
									<KeyRound size={13} aria-hidden="true" />
									<span>{t('admin.clients.rotateSecret')}</span>
								</button>
							{/if}
						</div>
					</div>

					<div class="mt-3 flex flex-wrap items-center gap-1.5 border-t border-border/60 pt-3">
						{#each client.allowed_scopes as scope (scope)}
							<code
								class="rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-fg-2"
							>
								{scope}
							</code>
						{/each}
					</div>
				</div>
			{/each}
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

<Modal
	bind:open={formOpen}
	title={editingId === null
		? t('admin.clients.createTitle')
		: t('admin.clients.editTitle', { name: editingName })}
>
	<form class="space-y-4" onsubmit={submitForm}>
		<div>
			<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-name">
				{t('admin.clients.name')}
			</label>
			<input id="client-name" class="input" bind:value={form.name} required />
		</div>

		<div>
			<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-desc">
				{t('admin.clients.description')}
				<span class="font-normal text-fg-3">({t('common.optional')})</span>
			</label>
			<input id="client-desc" class="input" bind:value={form.description} />
		</div>

		<div class="grid gap-3 sm:grid-cols-2">
			<div>
				<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-homepage">
					{t('admin.clients.homepageUrl')}
				</label>
				<input
					id="client-homepage"
					type="url"
					placeholder="https://example.com"
					class="input"
					bind:value={form.homepageUrl}
				/>
			</div>
			<div>
				<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-logo">
					{t('admin.clients.logoUrl')}
				</label>
				<input
					id="client-logo"
					type="url"
					placeholder="https://example.com/logo.png"
					class="input"
					bind:value={form.logoUrl}
				/>
			</div>
		</div>

		<div>
			<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-redirects">
				{t('admin.clients.redirectUris')}
			</label>
			<textarea
				id="client-redirects"
				rows="3"
				placeholder="https://app.example.com/callback"
				class="textarea font-mono text-xs"
				bind:value={form.redirectUris}
			></textarea>
			<p class="mt-1 text-xs text-fg-3">{t('admin.clients.redirectHint')}</p>
		</div>

		<div>
			<span class="mb-1.5 block text-xs font-medium text-fg-2">
				{t('admin.clients.scopes')}
			</span>

			<div class="space-y-3 rounded-lg border border-border bg-surface-2/40 p-3">
				<div>
					<p class="mb-1.5 text-[11px] font-medium uppercase tracking-wide text-fg-3">
						{t('admin.clients.oidcScopes')}
					</p>
					<div class="flex flex-wrap gap-1.5">
						{#each oidcScopes as scope (scope)}
							{@const selected = form.selectedScopes.includes(scope)}
							<button
								type="button"
								class="rounded-md border px-2 py-1 font-mono text-xs transition-colors {selected
									? 'border-accent bg-accent/12 font-medium text-accent'
									: 'border-border bg-bg text-fg-2 hover:border-border-strong'}"
								onclick={() => toggleScope(scope)}
							>
								{scope}
							</button>
						{/each}
					</div>
				</div>

				{#each connectorScopeGroups as group (group.name)}
					<div>
						<p class="mb-1.5 text-[11px] font-medium uppercase tracking-wide text-fg-3">
							{group.label}
						</p>
						<div class="flex flex-wrap gap-1.5">
							{#each group.scopes as scope (scope)}
								{@const selected = form.selectedScopes.includes(scope)}
								<button
									type="button"
									class="rounded-md border px-2 py-1 font-mono text-xs transition-colors {selected
										? 'border-accent bg-accent/12 font-medium text-accent'
										: 'border-border bg-bg text-fg-2 hover:border-border-strong'}"
									onclick={() => toggleScope(scope)}
								>
									{scope}
								</button>
							{/each}
						</div>
					</div>
				{/each}

				{#if customSelectedScopes.length > 0}
					<div class="flex flex-wrap gap-1.5">
						{#each customSelectedScopes as scope (scope)}
							<button
								type="button"
								class="inline-flex items-center gap-1 rounded-md border border-accent bg-accent/12 px-2 py-1 font-mono text-xs font-medium text-accent"
								onclick={() => toggleScope(scope)}
							>
								<span>{scope}</span>
								<X size={11} aria-hidden="true" />
							</button>
						{/each}
					</div>
				{/if}

				<div class="flex items-center gap-2 pt-1">
					<input
						type="text"
						class="input h-8 font-mono text-xs"
						placeholder={t('admin.clients.customScopePlaceholder')}
						bind:value={form.customScope}
						onkeydown={(e) => {
							if (e.key === 'Enter') {
								e.preventDefault();
								addCustomScope();
							}
						}}
					/>
					<button type="button" class="btn-secondary compact" onclick={addCustomScope}>
						{t('admin.clients.addScope')}
					</button>
				</div>
			</div>
		</div>

		<div class="grid gap-3 sm:grid-cols-2">
			<label class="flex items-center gap-2 text-sm text-fg">
				<input type="checkbox" bind:checked={form.confidential} disabled={editingId !== null} />
				<span>{t('admin.clients.confidential')}</span>
			</label>

			<label class="flex items-center gap-2 text-sm text-fg">
				<input type="checkbox" bind:checked={form.rawAccess} />
				<span>{t('admin.clients.rawAccess')}</span>
			</label>
		</div>

		<div>
			<label class="mb-1.5 block text-xs font-medium text-fg-2" for="client-status">
				{t('admin.clients.status')}
			</label>
			<select id="client-status" class="select" bind:value={form.status}>
				{#each statuses as status (status)}
					<option value={status}>{t(`status.${status}`)}</option>
				{/each}
			</select>
		</div>

		{#if formError}
			<div class="banner-error" role="alert">
				<AlertCircle size={15} class="mt-0.5 shrink-0" aria-hidden="true" />
				<span>{formError}</span>
			</div>
		{/if}

		<div class="flex items-center justify-end gap-2 pt-2">
			<button
				type="button"
				class="btn-secondary compact"
				disabled={saving}
				onclick={() => (formOpen = false)}
			>
				{t('common.cancel')}
			</button>
			<button type="submit" class="btn-primary compact" disabled={saving}>
				{saving ? t('common.saving') : t('common.save')}
			</button>
		</div>
	</form>
</Modal>

<Modal
	bind:open={secretOpen}
	title={t('admin.clients.secretTitle')}
	description={t('admin.clients.secretDesc')}
>
	{#if secret}
		<div class="space-y-4">
			<code
				class="block break-all rounded-lg border border-border bg-surface-2 p-3 font-mono text-xs text-fg"
			>
				{secret.secret}
			</code>
			<div class="flex items-center justify-end gap-2">
				<CopyButton value={secret.secret} />
				<button
					type="button"
					class="btn-primary compact"
					onclick={() => (secretOpen = false)}
				>
					{t('common.close')}
				</button>
			</div>
		</div>
	{/if}
</Modal>

<ConfirmDialog
	bind:open={rotateOpen}
	title={t('admin.clients.rotateTitle')}
	description={t('admin.clients.rotateDesc')}
	confirmLabel={t('admin.clients.rotateSecret')}
	danger={true}
	busy={busyId !== ''}
	onConfirm={runRotate}
/>
