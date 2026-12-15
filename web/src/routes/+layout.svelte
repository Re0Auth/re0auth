<script lang="ts">
	import { onMount } from 'svelte';
	import { fade } from 'svelte/transition';
	import { onNavigate } from '$app/navigation';
	import { navigating, page } from '$app/state';
	import favicon from '#lib/assets/favicon.svg';
	import SiteFooter from '#lib/components/layouts/SiteFooter.svelte';
	import SiteHeader from '#lib/components/layouts/SiteHeader.svelte';
	import ToastViewport from '#lib/components/ui/ToastViewport.svelte';
	import { getLocale } from '#lib/i18n.ts';
	import { ensureSession } from '#lib/session.svelte.ts';
	import { initTheme } from '#lib/theme.svelte.ts';
	import type { LayoutProps } from './$types';
	import './layout.css';

	const AUTH_ROUTES = ['/login', '/onboarding', '/consent', '/device'];

	let { children }: LayoutProps = $props();

	const isAuthRoute = $derived(
		AUTH_ROUTES.some(
			(prefix) => page.url.pathname === prefix || page.url.pathname.startsWith(`${prefix}/`)
		)
	);

	onMount(() => {
		initTheme();
		void ensureSession();
	});

	$effect(() => {
		document.documentElement.lang = getLocale();
	});

	onNavigate((navigation) => {
		if (!document.startViewTransition) return;
		if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
		if (navigation.from?.url.pathname === navigation.to?.url.pathname) return;

		return new Promise((resolve) => {
			document.startViewTransition(async () => {
				resolve();
				await navigation.complete;
			});
		});
	});
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
</svelte:head>

{#if navigating.to}
	<div
		class="pointer-events-none fixed inset-x-0 top-0 z-50 h-0.5 overflow-hidden bg-border/30"
		transition:fade={{ duration: 120 }}
		aria-hidden="true"
	>
		<div class="route-progress-bar h-full w-1/2 bg-link"></div>
	</div>
{/if}

{#if isAuthRoute}
	{@render children()}
{:else}
	<div class="flex min-h-dvh flex-col bg-bg text-fg">
		<SiteHeader />
		<main class="flex-1">
			<div class="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
				{@render children()}
			</div>
		</main>
		<SiteFooter />
	</div>
{/if}

<ToastViewport />
