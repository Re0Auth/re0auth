<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Bot,
		Database,
		Gamepad2,
		Globe,
		KeyRound,
		Layers,
		Pause,
		Play,
		ShieldCheck,
		Terminal
	} from 'lucide-svelte';
	import { t } from '#lib/i18n.ts';

	interface FlowRoute {
		upstreamIndex: number;
		downstreamIndex: number;
		scope: string;
	}

	const routes: FlowRoute[] = [
		{ upstreamIndex: 0, downstreamIndex: 0, scope: 'phigros.phihub.read' },
		{ upstreamIndex: 1, downstreamIndex: 1, scope: 'maimai.lxns.read' },
		{ upstreamIndex: 2, downstreamIndex: 2, scope: 'maimai.diving_fish.read' }
	];

	const upstreams = [
		{
			id: 'phihub',
			name: 'PhiHub',
			tag: 'OAuth / Token',
			icon: Gamepad2
		},
		{
			id: 'lxns',
			name: 'LXNS',
			tag: 'OAuth / Key',
			icon: Layers
		},
		{
			id: 'diving-fish',
			name: 'Diving-Fish',
			tag: 'Token',
			icon: Database
		}
	] as const;

	const downstreams = $derived([
		{ id: 'bot', name: t('home.diagram.bot'), tag: 'QQ / Discord', icon: Bot },
		{ id: 'web', name: t('home.diagram.web'), tag: 'OAuth + PKCE', icon: Globe },
		{ id: 'cli', name: t('home.diagram.cli'), tag: 'Device Flow', icon: Terminal }
	]);

	let activeRoute = $state(0);
	let hovered = $state(false);
	let focused = $state(false);
	let userPaused = $state(false);
	const paused = $derived(hovered || focused || userPaused);

	const currentRoute = $derived(routes[activeRoute] ?? routes[0]);
	const activeUpstream = $derived(upstreams[currentRoute.upstreamIndex]);
	const activeDownstream = $derived(downstreams[currentRoute.downstreamIndex]);

	// Normalized SVG coordinates (viewBox 0 0 1000 300) matching the 3-row x 3-column grid
	const leftPaths = [
		'M 296 50 C 350 50, 355 130, 396 136',
		'M 296 150 C 345 150, 355 150, 396 150',
		'M 296 250 C 350 250, 355 170, 396 164'
	] as const;

	const rightPaths = [
		'M 604 136 C 645 130, 650 50, 704 50',
		'M 604 150 C 645 150, 655 150, 704 150',
		'M 604 164 C 645 170, 650 250, 704 250'
	] as const;

	onMount(() => {
		const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		if (reduced) return;

		const timer = window.setInterval(() => {
			if (!paused) {
				activeRoute = (activeRoute + 1) % routes.length;
			}
		}, 3200);

		return () => window.clearInterval(timer);
	});

	function focusUpstream(index: number): void {
		const idx = routes.findIndex((r) => r.upstreamIndex === index);
		if (idx !== -1) activeRoute = idx;
	}

	function focusDownstream(index: number): void {
		const idx = routes.findIndex((r) => r.downstreamIndex === index);
		if (idx !== -1) activeRoute = idx;
	}
</script>

<div
	class="relative py-2"
	class:is-paused={paused}
	role="region"
	aria-label={t('home.diagram.label')}
	onmouseenter={() => (hovered = true)}
	onmouseleave={() => (hovered = false)}
	onfocusin={() => (focused = true)}
	onfocusout={(event) => {
		if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
			focused = false;
		}
	}}
>
	<!-- Subtle open-canvas dot field -->
	<div class="diagram-dots pointer-events-none absolute -inset-4" aria-hidden="true"></div>

	<!-- Top column headers -->
	<div
		class="relative z-10 mb-2 grid grid-cols-[29.6%_40.8%_29.6%] items-center text-center text-xs font-medium text-balance text-fg-3 sm:mb-4 sm:tracking-wider sm:uppercase"
	>
		<span class="sm:text-left lg:truncate">{t('home.diagram.upstream')}</span>
		<span class="lg:truncate">{t('home.diagram.hub')}</span>
		<span class="sm:text-right lg:truncate">{t('home.diagram.downstream')}</span>
	</div>

	<!-- Main topology canvas -->
	<div class="relative z-10 h-63 sm:h-[340px] lg:h-[364px]">
		<!-- Connecting SVG curves + flowing pulses -->
		<svg
			class="pointer-events-none absolute inset-0 h-full w-full"
			viewBox="0 0 1000 300"
			preserveAspectRatio="none"
			aria-hidden="true"
		>
			{#each leftPaths as d, i (i)}
				{@const active = currentRoute.upstreamIndex === i}
				<path
					{d}
					fill="none"
					stroke={active ? 'var(--accent)' : 'var(--border-strong)'}
					stroke-opacity={active ? 0.55 : 0.55}
					stroke-width={active ? 1.6 : 1.15}
					vector-effect="non-scaling-stroke"
					class="transition-all duration-300"
				/>
				<path
					{d}
					pathLength="100"
					fill="none"
					stroke="var(--accent)"
					stroke-width={active ? 2.1 : 1.4}
					stroke-linecap="round"
					vector-effect="non-scaling-stroke"
					class="beam-line {active ? 'beam-active' : 'beam-idle'}"
					style="animation-delay: {i * 0.65}s;"
				/>
			{/each}

			{#each rightPaths as d, i (i)}
				{@const active = currentRoute.downstreamIndex === i}
				<path
					{d}
					fill="none"
					stroke={active ? 'var(--accent)' : 'var(--border-strong)'}
					stroke-opacity={active ? 0.55 : 0.55}
					stroke-width={active ? 1.6 : 1.15}
					vector-effect="non-scaling-stroke"
					class="transition-all duration-300"
				/>
				<path
					{d}
					pathLength="100"
					fill="none"
					stroke="var(--accent)"
					stroke-width={active ? 2.1 : 1.4}
					stroke-linecap="round"
					vector-effect="non-scaling-stroke"
					class="beam-line {active ? 'beam-active' : 'beam-idle'}"
					style="animation-delay: {0.45 + i * 0.65}s;"
				/>
			{/each}
		</svg>

		<!-- 3-column HTML node layout aligned with the SVG coordinates -->
		<div class="relative z-10 grid h-full grid-cols-[29.6%_40.8%_29.6%] items-center">
			<!-- Left: Upstream services -->
			<div class="grid h-full grid-rows-3 items-center max-lg:grid-cols-1">
				{#each upstreams as item, i (item.id)}
					{@const Icon = item.icon}
					{@const active = currentRoute.upstreamIndex === i}
					<button
						type="button"
						class="group flex h-18 w-full cursor-pointer flex-col items-center justify-center gap-1 rounded-xl border px-1 transition-all duration-200 sm:h-auto sm:flex-row sm:gap-2 sm:p-2.5 sm:text-left md:gap-3 md:p-3.5 {active
							? 'border-link/60 bg-surface shadow-xs'
							: 'border-border/80 bg-surface/65 hover:border-border-strong hover:bg-surface'}"
						onmouseenter={() => focusUpstream(i)}
						onfocus={() => focusUpstream(i)}
						onclick={() => focusUpstream(i)}
					>
						<span
							class="flex size-7 shrink-0 items-center justify-center rounded-lg border transition-colors sm:size-9 {active
								? 'border-link/40 bg-bg text-link'
								: 'border-border bg-bg text-fg-2 group-hover:text-fg'}"
						>
							<Icon size={16} aria-hidden="true" />
						</span>
						<span class="min-w-0 sm:flex-1">
							<span class="block text-xs font-semibold text-fg max-lg:text-balance sm:text-sm lg:truncate">{item.name}</span>
							<span class="mono hidden truncate text-[11px] text-fg-3 sm:block">{item.tag}</span>
						</span>
					</button>
				{/each}
			</div>

			<!-- Center: Re0Auth Hub -->
			<div class="flex items-center justify-center sm:px-2">
				<div class="relative flex w-[78%] max-w-[196px] flex-col items-center">
					<div
						class="hub-halo pointer-events-none absolute -inset-4 rounded-2xl"
						aria-hidden="true"
					></div>

					<div
						class="relative w-full rounded-2xl border border-border-strong bg-surface px-1 py-4 text-center shadow-sm sm:px-4 sm:py-7"
					>
						<div
							class="mx-auto flex size-10 items-center justify-center rounded-xl bg-primary text-primary-fg shadow-xs sm:size-14 sm:rounded-2xl"
						>
							<KeyRound size={26} class="max-sm:size-5" strokeWidth={2.2} aria-hidden="true" />
						</div>
						<div class="mt-2 text-base font-bold tracking-tight text-fg sm:mt-3.5 sm:text-xl">
							{t('site.brand')}
						</div>
						<div class="mono mt-1 text-[11px] text-fg-3 max-sm:px-1 max-sm:text-balance sm:text-xs">
							{t('home.diagram.protocol')}
						</div>
					</div>
				</div>
			</div>

			<!-- Right: Downstream services -->
			<div class="grid h-full grid-rows-3 items-center max-lg:grid-cols-1">
				{#each downstreams as item, i (item.id)}
					{@const Icon = item.icon}
					{@const active = currentRoute.downstreamIndex === i}
					<button
						type="button"
						class="group flex h-18 w-full cursor-pointer flex-col items-center justify-center gap-1 rounded-xl border px-1 transition-all duration-200 sm:h-auto sm:flex-row sm:gap-2 sm:p-2.5 sm:text-left md:gap-3 md:p-3.5 {active
							? 'border-link/60 bg-surface shadow-xs'
							: 'border-border/80 bg-surface/65 hover:border-border-strong hover:bg-surface'}"
						onmouseenter={() => focusDownstream(i)}
						onfocus={() => focusDownstream(i)}
						onclick={() => focusDownstream(i)}
					>
						<span
							class="flex size-7 shrink-0 items-center justify-center rounded-lg border transition-colors sm:size-9 {active
								? 'border-link/30 bg-link/10 text-link'
								: 'border-border bg-bg text-fg-2 group-hover:text-fg'}"
						>
							<Icon size={16} aria-hidden="true" />
						</span>
						<span class="min-w-0 sm:flex-1">
							<span class="block text-xs font-semibold text-fg max-lg:text-balance sm:text-sm lg:truncate">{item.name}</span>
							<span class="mono hidden truncate text-[11px] text-fg-3 sm:block">{item.tag}</span>
						</span>
					</button>
				{/each}
			</div>
		</div>
	</div>

	<!-- Editorial figure caption / live route bar -->
	<div
		class="relative z-10 mt-3 flex flex-col flex-wrap items-center gap-1.5 border-t border-border/70 pt-3 text-xs text-fg-2 sm:mt-6 sm:flex-row sm:justify-between sm:gap-2 sm:pt-3.5"
	>
		<div class="flex min-w-0 items-center gap-2">
			<span class="h-1.5 w-1.5 shrink-0 rounded-full bg-link" aria-hidden="true"></span>
			<span class="truncate font-medium text-fg">{activeUpstream.name}</span>
			<span class="text-fg-3" aria-hidden="true">→</span>
			<span class="truncate font-medium text-fg">{activeDownstream.name}</span>
			<code
				class="mono hidden rounded border border-border bg-surface px-2 py-0.5 text-[11px] text-fg-2 sm:inline-block"
			>
				{currentRoute.scope}
			</code>
		</div>
		<div class="inline-flex items-center gap-2">
			<button
				type="button"
				class="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2 py-1 text-[11px] text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
				aria-pressed={userPaused}
				onclick={() => (userPaused = !userPaused)}
			>
				{#if userPaused}
					<Play size={11} aria-hidden="true" />
				{:else}
					<Pause size={11} aria-hidden="true" />
				{/if}
				<span>{userPaused ? t('home.diagram.resume') : t('home.diagram.pause')}</span>
			</button>
			<span class="inline-flex items-center gap-1.5 text-fg-3">
				<ShieldCheck size={13} class="text-success" aria-hidden="true" />
				<span>{t('home.diagram.flowNote')}</span>
			</span>
		</div>
	</div>
</div>

<style>
	.diagram-dots {
		background-image: radial-gradient(
			circle,
			color-mix(in oklch, var(--border-strong) 45%, transparent) 1px,
			transparent 1px
		);
		background-size: 20px 20px;
		mask-image: radial-gradient(ellipse 80% 75% at 50% 50%, black 20%, transparent 92%);
	}

	.hub-halo {
		background: radial-gradient(
			circle at 50% 50%,
			color-mix(in oklch, var(--accent) 16%, transparent),
			transparent 70%
		);
		animation: hub-breathe 3.4s ease-in-out infinite;
	}

	.beam-line {
		stroke-dasharray: 14 86;
		stroke-dashoffset: 100;
		animation: beam-travel 2.4s linear infinite;
	}

	.beam-idle {
		stroke-opacity: 0.22;
		animation-duration: 3.4s;
	}

	.beam-active {
		stroke-opacity: 0.95;
		animation-duration: 1.8s;
	}

	.is-paused .hub-halo,
	.is-paused .beam-line {
		animation-play-state: paused;
	}

	@media (prefers-reduced-motion: reduce) {
		.hub-halo,
		.beam-line {
			animation: none;
		}
	}

	@keyframes beam-travel {
		from {
			stroke-dashoffset: 100;
		}
		to {
			stroke-dashoffset: -14;
		}
	}

	@keyframes hub-breathe {
		0%,
		100% {
			opacity: 0.55;
			transform: scale(0.98);
		}
		50% {
			opacity: 1;
			transform: scale(1.03);
		}
	}
</style>
