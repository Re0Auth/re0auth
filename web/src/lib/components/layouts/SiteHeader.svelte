<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { Globe, KeyRound, Menu, Monitor, Moon, Sun, X } from 'lucide-svelte';
	import { apiGet, meSchema, type Me } from '#lib/api.ts';
	import { getLocale, setLocale, t } from '#lib/i18n.ts';

	type ThemeMode = 'light' | 'dark' | 'system';

	let {
		width = 'default'
	}: {
		width?: 'default' | 'wide';
	} = $props();

	let me = $state<Me | null>(null);
	let open = $state(false);
	let mode = $state<ThemeMode>('system');

	const containerClass = $derived(width === 'wide' ? 'max-w-[1440px]' : 'max-w-6xl');

	onMount(async () => {
		mode = (document.documentElement.dataset.themeMode as ThemeMode) ?? 'system';
		try {
			me = await apiGet('/api/me', meSchema);
		} catch {
			me = null;
		}
	});

	const themeOrder: ThemeMode[] = ['light', 'dark', 'system'];

	function applyTheme(next: ThemeMode): void {
		const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
		const resolved = next === 'system' ? (prefersDark ? 'dark' : 'light') : next;
		document.documentElement.dataset.themeMode = next;
		document.documentElement.dataset.theme = resolved;
	}

	function cycleTheme(): void {
		const next = themeOrder[(themeOrder.indexOf(mode) + 1) % themeOrder.length] ?? 'system';
		mode = next;
		localStorage.setItem('theme', next);
		applyTheme(next);
	}

	function toggleLocale(): void {
		setLocale(getLocale() === 'zh-CN' ? 'en' : 'zh-CN');
	}

	function isNavActive(href: string): boolean {
		const current = page.url.pathname;
		return current === href || current.startsWith(`${href}/`);
	}
</script>

<header class="sticky top-0 z-40 border-b border-border bg-bg/85 backdrop-blur-md">
	<nav
		class="mx-auto flex h-14 {containerClass} items-center justify-between gap-4 px-4 sm:px-6 lg:px-8"
	>
		<div class="flex items-center gap-6">
			<a href="/" class="flex items-center gap-2 text-sm font-semibold tracking-tight text-fg">
				<span class="flex h-6 w-6 items-center justify-center rounded-md bg-primary text-primary-fg">
					<KeyRound size={13} strokeWidth={2.2} aria-hidden="true" />
				</span>
				<span>{t('site.brand')}</span>
			</a>

			<div class="hidden items-center gap-1 sm:flex">
				<a
					class="rounded-md px-2.5 py-1.5 text-sm transition-colors {isNavActive('/about')
						? 'bg-hover font-medium text-fg'
						: 'text-fg-2 hover:bg-hover hover:text-fg'}"
					href="/about"
				>
					{t('site.nav.about')}
				</a>
				<a
					class="rounded-md px-2.5 py-1.5 text-sm transition-colors {isNavActive('/device')
						? 'bg-hover font-medium text-fg'
						: 'text-fg-2 hover:bg-hover hover:text-fg'}"
					href="/device"
				>
					{t('site.nav.device')}
				</a>
				{#if me}
					<a
						class="rounded-md px-2.5 py-1.5 text-sm transition-colors {isNavActive('/account')
							? 'bg-hover font-medium text-fg'
							: 'text-fg-2 hover:bg-hover hover:text-fg'}"
						href="/account"
					>
						{t('site.nav.account')}
					</a>
					{#if me.user.role === 'admin'}
						<a
							class="rounded-md px-2.5 py-1.5 text-sm transition-colors {isNavActive('/admin')
								? 'bg-hover font-medium text-fg'
								: 'text-fg-2 hover:bg-hover hover:text-fg'}"
							href="/admin"
						>
							{t('site.nav.admin')}
						</a>
					{/if}
				{/if}
			</div>
		</div>

		<div class="flex items-center gap-1.5">
			<button
				class="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 text-xs font-medium text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
				type="button"
				onclick={toggleLocale}
				aria-label={t('language')}
			>
				<Globe size={13} aria-hidden="true" />
				<span>{getLocale() === 'zh-CN' ? 'EN' : '中文'}</span>
			</button>

			<button
				class="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border bg-surface text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
				type="button"
				aria-label={t('site.theme.toggle')}
				onclick={cycleTheme}
			>
				{#if mode === 'light'}
					<Sun size={15} aria-hidden="true" />
				{:else if mode === 'dark'}
					<Moon size={15} aria-hidden="true" />
				{:else}
					<Monitor size={15} aria-hidden="true" />
				{/if}
			</button>

			{#if !me}
				<a class="btn-primary compact hidden sm:inline-flex" href="/login">
					{t('site.nav.login')}
				</a>
			{:else}
				<a
					class="hidden items-center gap-2 rounded-md border border-border bg-surface px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:border-border-strong sm:inline-flex"
					href="/account"
				>
					<span class="h-1.5 w-1.5 shrink-0 rounded-full bg-success" aria-hidden="true"></span>
					<span class="max-w-48 truncate">{me.user.display_name}</span>
				</a>
			{/if}

			<button
				class="inline-flex h-8 w-8 items-center justify-center rounded-md text-fg-2 hover:bg-hover hover:text-fg sm:hidden"
				type="button"
				aria-label="Menu"
				aria-expanded={open}
				onclick={() => (open = !open)}
			>
				{#if open}<X size={18} aria-hidden="true" />{:else}<Menu size={18} aria-hidden="true" />{/if}
			</button>
		</div>
	</nav>

	{#if open}
		<div class="border-t border-border bg-surface px-4 py-3 sm:hidden">
			<div class="grid gap-1">
				<a class="rounded-md px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg" href="/about">
					{t('site.nav.about')}
				</a>
				<a class="rounded-md px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg" href="/device">
					{t('site.nav.device')}
				</a>
				{#if me}
					<a class="rounded-md px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg" href="/account">
						{t('site.nav.account')}
					</a>
					{#if me.user.role === 'admin'}
						<a class="rounded-md px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg" href="/admin">
							{t('site.nav.admin')}
						</a>
					{/if}
				{:else}
					<a class="rounded-md px-2.5 py-2 text-sm font-medium text-fg hover:bg-hover" href="/login">
						{t('site.nav.login')}
					</a>
				{/if}
			</div>
		</div>
	{/if}
</header>
