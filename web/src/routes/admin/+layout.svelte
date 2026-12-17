<script lang="ts">
	import { onMount, setContext } from 'svelte';
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import {
		AlertCircle,
		AppWindow,
		ArrowLeft,
		LayoutDashboard,
		Link,
		Lock,
		Plug,
		ScrollText,
		ShieldAlert,
		Users
	} from 'lucide-svelte';
	import { ApiError, apiGet, currentLocation, meSchema, openLogin, type Me } from '#lib/api.ts';
	import { t } from '#lib/i18n.ts';
	import {
		clearSession,
		getSession,
		getSessionEpoch,
		isSessionLoaded,
		setSession
	} from '#lib/session.svelte.ts';

	let { children }: { children: Snippet } = $props();

	let gate = $state<'checking' | 'ready' | 'forbidden' | 'login' | 'error'>('checking');
	let me = $state<Me | null>(null);

	setContext('admin-me', () => me);

	onMount(async () => {
		if (isSessionLoaded()) {
			const cached = getSession();
			if (cached) {
				me = cached;
				gate = cached.user.role === 'admin' ? 'ready' : 'forbidden';
			}
		}
		const epoch = getSessionEpoch();
		try {
			const res = await apiGet('/api/me', meSchema);
			if (epoch !== getSessionEpoch()) return;
			setSession(res);
			me = res;
			gate = res.user.role === 'admin' ? 'ready' : 'forbidden';
		} catch (cause) {
			if (cause instanceof ApiError && cause.status === 401) {
				clearSession();
				me = null;
				gate = 'login';
			} else if (!me) {
				gate = 'error';
			}
		}
	});

	const sections = $derived([
		{ href: '/admin', label: t('admin.nav.overview'), icon: LayoutDashboard, exact: true },
		{ href: '/admin/clients', label: t('admin.nav.clients'), icon: AppWindow, exact: false },
		{ href: '/admin/users', label: t('admin.nav.users'), icon: Users, exact: false },
		{ href: '/admin/bindings', label: t('admin.nav.bindings'), icon: Link, exact: false },
		{ href: '/admin/audit', label: t('admin.nav.audit'), icon: ScrollText, exact: false },
		{ href: '/admin/connectors', label: t('admin.nav.connectors'), icon: Plug, exact: false }
	]);

	function isActive(href: string, exact: boolean): boolean {
		const current = page.url.pathname;
		return exact ? current === href : current === href || current.startsWith(`${href}/`);
	}
</script>

<svelte:head>
	<title>{t('admin.title')} — {t('site.brand')}</title>
</svelte:head>

{#if gate === 'checking'}
	<div class="surface-card p-6">
		<div class="flex items-center gap-3">
			<div class="h-4 w-4 animate-spin rounded-full border-2 border-border border-t-fg"></div>
			<span class="text-sm text-fg-2">{t('admin.checking')}</span>
		</div>
	</div>
{:else if gate === 'login'}
	<div class="surface-card mx-auto max-w-md p-6">
		<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-surface-2 text-fg-2">
			<Lock size={18} aria-hidden="true" />
		</div>
		<h1 class="mt-4 text-lg font-semibold text-fg">{t('admin.loginTitle')}</h1>
		<p class="mt-1.5 text-sm text-fg-2">{t('admin.loginBody')}</p>
		<div class="mt-5 flex items-center gap-2">
			<button
				type="button"
				class="btn-primary compact"
				onclick={() => openLogin(currentLocation())}
			>
				{t('admin.loginAction')}
			</button>
			<a class="btn-secondary compact" href="/">{t('common.back')}</a>
		</div>
	</div>
{:else if gate === 'forbidden'}
	<div class="surface-card mx-auto max-w-md p-6">
		<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-danger/10 text-danger">
			<ShieldAlert size={18} aria-hidden="true" />
		</div>
		<h1 class="mt-4 text-lg font-semibold text-fg">{t('admin.forbiddenTitle')}</h1>
		<p class="mt-1.5 text-sm text-fg-2">{t('admin.forbiddenBody')}</p>
		<div class="mt-5">
			<a class="btn-secondary compact" href="/account">{t('admin.nav.backToPortal')}</a>
		</div>
	</div>
{:else if gate === 'error'}
	<div class="banner-error" role="alert">
		<AlertCircle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
		<span>{t('admin.loadFailed')}</span>
	</div>
{:else}
	<div class="flex flex-col gap-6 lg:flex-row lg:items-start lg:gap-8">
		<aside
			class="w-full shrink-0 lg:sticky lg:top-20 lg:w-56 lg:border-r lg:border-border lg:pr-6"
		>
			<div class="mb-3 flex items-center justify-between lg:mb-4">
				<h1 class="text-base font-semibold tracking-tight text-fg">
					{t('admin.title')}
				</h1>
				<a
					href="/account"
					class="inline-flex items-center gap-1 text-xs font-medium text-fg-2 transition-colors hover:text-fg lg:hidden"
				>
					<ArrowLeft size={13} aria-hidden="true" />
					<span>{t('admin.nav.backToPortal')}</span>
				</a>
			</div>

			<nav class="flex flex-wrap gap-1 lg:flex-col">
				{#each sections as section (section.href)}
					{@const active = isActive(section.href, section.exact)}
					{@const Icon = section.icon}
					<a
						href={section.href}
						class="inline-flex items-center gap-2.5 rounded-lg px-3 py-1.5 text-sm transition-colors {active
							? 'bg-surface-2 font-medium text-fg'
							: 'text-fg-2 hover:bg-hover/60 hover:text-fg'}"
					>
						<Icon
							size={15}
							class={active ? 'text-fg' : 'text-fg-3'}
							aria-hidden="true"
						/>
						<span>{section.label}</span>
					</a>
				{/each}
			</nav>

			<div class="mt-4 hidden border-t border-border pt-3 lg:block">
				<a
					href="/account"
					class="inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium text-fg-2 transition-colors hover:bg-hover/60 hover:text-fg"
				>
					<ArrowLeft size={14} aria-hidden="true" />
					<span>{t('admin.nav.backToPortal')}</span>
				</a>
			</div>
		</aside>

		<div class="min-w-0 flex-1">
			{@render children()}
		</div>
	</div>
{/if}
