<script lang="ts">
	import { cubicOut } from 'svelte/easing';
	import { fly, slide } from 'svelte/transition';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { DropdownMenu } from 'bits-ui';
	import {
		ChevronDown,
		Globe,
		KeyRound,
		LayoutDashboard,
		LogOut,
		Menu,
		Monitor,
		Moon,
		ShieldCheck,
		Sun,
		X
	} from 'lucide-svelte';
	import { getLocale, setLocale, t } from '#lib/i18n.ts';
	import { getSession, isSessionLoaded, signOutSession } from '#lib/session.svelte.ts';
	import { cycleTheme, getThemeMode } from '#lib/theme.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { errorMessage } from '#lib/api.ts';

	let open = $state(false);
	let menuOpen = $state(false);

	const me = $derived(getSession());
	const sessionReady = $derived(isSessionLoaded());
	const mode = $derived(getThemeMode());

	function toggleLocale(): void {
		setLocale(getLocale() === 'zh-CN' ? 'en' : 'zh-CN');
	}

	function isNavActive(href: string): boolean {
		const current = page.url.pathname;
		return current === href || current.startsWith(`${href}/`);
	}

	async function handleSignOut(): Promise<void> {
		open = false;
		menuOpen = false;
		try {
			await signOutSession();
		} catch (err) {
			toast.error(errorMessage(err));
		}
	}
</script>

<header class="site-header-chrome sticky top-0 z-40 border-b border-border bg-bg/85 backdrop-blur-md">
	<nav
		class="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8"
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
					class="rounded-lg px-2.5 py-1.5 text-sm transition-colors {isNavActive('/about')
						? 'bg-hover font-medium text-fg'
						: 'text-fg-2 hover:bg-hover hover:text-fg'}"
					href="/about"
				>
					{t('site.nav.about')}
				</a>
				<a
					class="rounded-lg px-2.5 py-1.5 text-sm transition-colors {isNavActive('/device')
						? 'bg-hover font-medium text-fg'
						: 'text-fg-2 hover:bg-hover hover:text-fg'}"
					href="/device"
				>
					{t('site.nav.device')}
				</a>
				{#if me}
					<a
						class="rounded-lg px-2.5 py-1.5 text-sm transition-colors {isNavActive('/account')
							? 'bg-hover font-medium text-fg'
							: 'text-fg-2 hover:bg-hover hover:text-fg'}"
						href="/account"
					>
						{t('site.nav.account')}
					</a>
					{#if me.user.role === 'admin'}
						<a
							class="rounded-lg px-2.5 py-1.5 text-sm transition-colors {isNavActive('/admin')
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
				class="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 text-xs font-medium text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
				type="button"
				onclick={toggleLocale}
				aria-label={t('language')}
			>
				<Globe size={13} aria-hidden="true" />
				<span>{getLocale() === 'zh-CN' ? 'EN' : '中文'}</span>
			</button>

			<button
				class="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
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

			{#if !sessionReady}
				<div
					class="hidden h-8 w-20 animate-pulse rounded-lg border border-border bg-surface-2/60 sm:block"
					aria-hidden="true"
				></div>
			{:else if !me}
				<a class="btn-primary compact hidden sm:inline-flex" href="/login">
					{t('site.nav.login')}
				</a>
			{:else}
				<DropdownMenu.Root bind:open={menuOpen}>
					<DropdownMenu.Trigger
						class="hidden h-8 items-center gap-2 rounded-lg border border-border bg-surface px-2.5 text-xs font-medium text-fg transition-colors hover:border-border-strong sm:inline-flex"
					>
						<span class="h-1.5 w-1.5 shrink-0 rounded-full bg-success" aria-hidden="true"></span>
						<span class="max-w-36 truncate">{me.user.display_name}</span>
						<ChevronDown
							size={13}
							class="text-fg-3 transition-transform duration-150 {menuOpen ? 'rotate-180' : ''}"
							aria-hidden="true"
						/>
					</DropdownMenu.Trigger>

					<DropdownMenu.Portal>
						<DropdownMenu.Content forceMount sideOffset={8} align="end">
							{#snippet child({ wrapperProps, props, open: isOpen })}
								<div {...wrapperProps} class="z-50">
									{#if isOpen}
										<div
											{...props}
											transition:fly={{ y: -4, duration: 150, easing: cubicOut }}
											class="min-w-52 rounded-xl border border-border bg-surface p-1.5 text-sm shadow-xl outline-none dark:shadow-black/50"
										>
											<div class="px-2.5 py-2">
												<p class="truncate text-xs font-medium text-fg">
													{me.user.display_name}
												</p>
												<p class="mt-0.5 text-[11px] text-fg-3">
													{me.user.role === 'admin' ? t('status.admin') : t('status.user')}
												</p>
											</div>

											<DropdownMenu.Separator class="my-1 h-px bg-border" />

											<DropdownMenu.Item
												onSelect={() => void goto('/account')}
												class="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-fg-2 transition-colors outline-none data-[highlighted]:bg-hover data-[highlighted]:text-fg"
											>
												<LayoutDashboard size={14} aria-hidden="true" />
												<span>{t('site.nav.account')}</span>
											</DropdownMenu.Item>

											{#if me.user.role === 'admin'}
												<DropdownMenu.Item
													onSelect={() => void goto('/admin')}
													class="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-fg-2 transition-colors outline-none data-[highlighted]:bg-hover data-[highlighted]:text-fg"
												>
													<ShieldCheck size={14} aria-hidden="true" />
													<span>{t('site.nav.admin')}</span>
												</DropdownMenu.Item>
											{/if}

											<DropdownMenu.Separator class="my-1 h-px bg-border" />

											<DropdownMenu.Item
												onSelect={() => void handleSignOut()}
												class="flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-danger transition-colors outline-none data-[highlighted]:bg-danger/10"
											>
												<LogOut size={14} aria-hidden="true" />
												<span>{t('site.nav.signOut')}</span>
											</DropdownMenu.Item>
										</div>
									{/if}
								</div>
							{/snippet}
						</DropdownMenu.Content>
					</DropdownMenu.Portal>
				</DropdownMenu.Root>
			{/if}

			<button
				class="inline-flex h-8 w-8 items-center justify-center rounded-lg text-fg-2 hover:bg-hover hover:text-fg sm:hidden"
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
		<div
			class="border-t border-border bg-surface px-4 py-3 sm:hidden"
			transition:slide={{ duration: 160, easing: cubicOut }}
		>
			<div class="grid gap-1">
				<a
					class="rounded-lg px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg"
					href="/about"
					onclick={() => (open = false)}
				>
					{t('site.nav.about')}
				</a>
				<a
					class="rounded-lg px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg"
					href="/device"
					onclick={() => (open = false)}
				>
					{t('site.nav.device')}
				</a>
				{#if me}
					<a
						class="rounded-lg px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg"
						href="/account"
						onclick={() => (open = false)}
					>
						{t('site.nav.account')}
					</a>
					{#if me.user.role === 'admin'}
						<a
							class="rounded-lg px-2.5 py-2 text-sm text-fg-2 hover:bg-hover hover:text-fg"
							href="/admin"
							onclick={() => (open = false)}
						>
							{t('site.nav.admin')}
						</a>
					{/if}
					<button
						type="button"
						class="rounded-lg px-2.5 py-2 text-left text-sm text-danger hover:bg-danger/10"
						onclick={handleSignOut}
					>
						{t('site.nav.signOut')}
					</button>
				{:else}
					<a
						class="rounded-lg px-2.5 py-2 text-sm font-medium text-fg hover:bg-hover"
						href="/login"
						onclick={() => (open = false)}
					>
						{t('site.nav.login')}
					</a>
				{/if}
			</div>
		</div>
	{/if}
</header>
