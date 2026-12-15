<script lang="ts">
	import { onMount } from 'svelte';
	import { ArrowRight, ChevronDown, KeyRound, Layers, ShieldCheck } from 'lucide-svelte';
	import GatewayDiagram from '#lib/components/home/GatewayDiagram.svelte';
	import HowItWorksDemo from '#lib/components/home/HowItWorksDemo.svelte';
	import BrushUnderline from '#lib/components/ui/BrushUnderline.svelte';
	import SemanticReveal from '#lib/components/ui/SemanticReveal.svelte';
	import { t } from '#lib/i18n.ts';
	import { getSession } from '#lib/session.svelte.ts';
	import { virtualViewport } from '#lib/viewport.ts';

	const me = $derived(getSession());

	let heroReady = $state(false);
	let featuresVisible = $state(false);
	let closingVisible = $state(false);

	const heroLine1Parts = $derived([
		{ text: t('home.hero.line1Prefix') },
		{ text: t('home.hero.line1Accent'), class: 'font-semibold text-link' },
		{ text: t('home.hero.line1Suffix') }
	]);

	const heroLine2Prefix = $derived(t('home.hero.line2Prefix'));
	const heroLine2Accent = $derived(t('home.hero.line2Accent'));
	const heroLine2Suffix = $derived(t('home.hero.line2Suffix'));
	const heroLine2AccentDelay = $derived(heroLine2Prefix ? 430 : 260);
	const heroLine2SuffixDelay = $derived(heroLine2Prefix ? 515 : 430);
	const heroBrushDelay = $derived(heroLine2Prefix ? 640 : 540);

	onMount(() => {
		// Double rAF guarantees the browser commits the initial blurred frame before triggering transitions.
		let raf2 = 0;
		const raf1 = window.requestAnimationFrame(() => {
			raf2 = window.requestAnimationFrame(() => {
				heroReady = true;
			});
		});
		return () => {
			window.cancelAnimationFrame(raf1);
			window.cancelAnimationFrame(raf2);
		};
	});
</script>

<svelte:head>
	<title>{t('site.brand')} — {t('home.title')}</title>
</svelte:head>

<div class="mx-auto max-w-7xl space-y-10 sm:space-y-24">
	<!-- First screen: Full-viewport centered Split Hero + bottom Scroll-down cue -->
	<div class="flex min-h-[calc(100svh-5.5rem)] flex-col justify-between sm:min-h-[calc(100dvh-5.5rem)]">
		<div class="hidden h-4 shrink-0 lg:block" aria-hidden="true"></div>

		<section
			class="my-auto grid grid-cols-1 gap-8 sm:gap-12 sm:py-10 lg:grid-cols-[minmax(0,0.92fr)_minmax(0,1.18fr)] lg:items-center lg:gap-14 lg:py-0"
		>
		<div class="text-center sm:text-left">
			<h1 class="tracking-tight">
				<span
					class="block text-[clamp(1.25rem,6vw,1.5rem)] font-medium leading-tight text-fg-2 sm:text-3xl lg:text-[2.25rem]"
				>
					<SemanticReveal
						parts={heroLine1Parts}
						active={heroReady}
						granularity="char"
						delay={0}
						step={75}
						duration={560}
					/>
				</span>
				<span
					class="mt-1.5 block pb-3 text-[2.5rem] font-bold leading-[1.1] text-fg max-sm:[&:lang(en)]:text-[clamp(1.625rem,8vw,2.5rem)] sm:text-5xl lg:text-[3.75rem]"
				>{#if heroLine2Prefix}<SemanticReveal
							text={heroLine2Prefix}
							active={heroReady}
							granularity="char"
							delay={260}
							step={85}
							duration={600}
						/>{/if}<span class="relative inline-block text-link"><SemanticReveal
							text={heroLine2Accent}
							active={heroReady}
							granularity="char"
							delay={heroLine2AccentDelay}
							step={85}
							duration={600}
						/><BrushUnderline
							active={heroReady}
							delay={heroBrushDelay}
							class="absolute -bottom-3 left-0 h-5 w-[112%] -translate-x-[6%] sm:-bottom-4.5 sm:h-8 sm:w-[124%]"
						/></span>{#if heroLine2Suffix}<SemanticReveal
							text={heroLine2Suffix}
							active={heroReady}
							granularity="char"
							delay={heroLine2SuffixDelay}
							step={85}
							duration={600}
						/>{/if}</span>
			</h1>

			<p
				class="mt-4 max-w-xl text-base leading-relaxed text-balance text-fg-2 max-sm:mx-auto sm:mt-7 sm:text-lg sm:text-pretty lg:text-[1.125rem]"
			>
				<SemanticReveal
					text={t('home.subtitle')}
					active={heroReady}
					granularity="word"
					delay={540}
					step={28}
					duration={540}
				/>
			</p>

			<div
				class="reveal-block mt-6 flex flex-wrap items-center justify-center gap-3.5 sm:mt-9 sm:justify-start"
				class:is-visible={heroReady}
				style="--rb-delay: 640ms; --rb-dur: 580ms;"
			>
				{#if me}
					<a class="btn-primary min-h-[44px] px-5 text-[15px] max-sm:min-w-40" href="/account">
						<span>{t('home.enterAccount')}</span>
						<ArrowRight size={17} aria-hidden="true" />
					</a>
				{:else}
					<a class="btn-primary min-h-[44px] px-5 text-[15px] max-sm:min-w-40" href="/login">
						<span>{t('home.login')}</span>
						<ArrowRight size={17} aria-hidden="true" />
					</a>
				{/if}
			</div>

			<p
				class="reveal-block mt-4 max-w-xl text-xs leading-relaxed text-fg-3 max-sm:mx-auto max-sm:text-balance sm:mt-7 sm:text-[13px]"
				class:is-visible={heroReady}
				style="--rb-delay: 720ms; --rb-dur: 580ms;"
			>
				{t('home.disclaimer')}
				<span class="max-sm:whitespace-nowrap">
					<a
						class="whitespace-nowrap text-fg-2 underline decoration-border-strong underline-offset-4 transition-colors hover:text-fg"
						href="/legal/terms"
					>
						{t('site.footer.terms')}
					</a>
					<span aria-hidden="true"> · </span>
					<a
						class="whitespace-nowrap text-fg-2 underline decoration-border-strong underline-offset-4 transition-colors hover:text-fg"
						href="/legal/privacy"
					>
						{t('site.footer.privacy')}
					</a>
				</span>
			</p>
		</div>

		<div
			class="reveal-block"
			class:is-visible={heroReady}
			style="--rb-delay: 460ms; --rb-dur: 680ms;"
		>
			<GatewayDiagram />
		</div>
	</section>

	<!-- Scroll-down cue anchored at the bottom of the first screen -->
	<div
		class="reveal-block flex shrink-0 justify-center pb-2 sm:pt-6 sm:pb-4"
		class:is-visible={heroReady}
		style="--rb-delay: 760ms; --rb-dur: 640ms;"
	>
		<button
			type="button"
			class="scroll-cue group inline-flex cursor-pointer flex-col items-center gap-2 rounded-full px-6 py-3 text-fg-2 transition-colors hover:text-fg focus-visible:ring-2 focus-visible:ring-link focus-visible:outline-none"
			aria-label={t('home.howto.title')}
			onclick={() => {
				document.getElementById('features')?.scrollIntoView({ behavior: 'smooth' });
			}}
		>
			<span
				class="hidden h-11 w-[1.5px] bg-gradient-to-b from-transparent via-fg-3/65 to-fg-2 transition-colors group-hover:to-fg sm:block"
			></span>
			<span class="scroll-cue-arrows flex flex-col items-center -space-y-4">
				<span class="scroll-cue-a inline-flex">
					<ChevronDown size={28} strokeWidth={2.2} aria-hidden="true" />
				</span>
				<span class="scroll-cue-b inline-flex">
					<ChevronDown size={28} strokeWidth={2.2} aria-hidden="true" />
				</span>
			</span>
		</button>
	</div>
	</div>

	<!-- Borderless hairline-divided capabilities strip (virtual viewport triggered) -->
	<section
		id="features"
		class="scroll-mt-20 grid gap-6 border-y border-border/70 py-8 sm:scroll-mt-24 sm:grid-cols-3 sm:gap-10 sm:py-12"
		use:virtualViewport={{ onEnter: () => (featuresVisible = true) }}
	>
		<div class="space-y-2.5">
			<div class="flex items-center gap-2.5">
				<span
					class="reveal-block inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-fg-2"
					class:is-visible={featuresVisible}
					style="--rb-delay: 0ms; --rb-dur: 500ms;"
				>
					<KeyRound size={14} aria-hidden="true" />
				</span>
				<h2 class="text-sm font-semibold text-fg">
					<SemanticReveal
						text={t('home.features.identity.title')}
						active={featuresVisible}
						granularity="word"
						delay={40}
						step={40}
					/>
				</h2>
			</div>
			<p class="text-sm leading-relaxed text-fg-2">
				<SemanticReveal
					text={t('home.features.identity.desc')}
					active={featuresVisible}
					granularity="word"
					delay={120}
					step={24}
				/>
			</p>
		</div>

		<div class="space-y-2.5">
			<div class="flex items-center gap-2.5">
				<span
					class="reveal-block inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-fg-2"
					class:is-visible={featuresVisible}
					style="--rb-delay: 140ms; --rb-dur: 500ms;"
				>
					<Layers size={14} aria-hidden="true" />
				</span>
				<h2 class="text-sm font-semibold text-fg">
					<SemanticReveal
						text={t('home.features.bindings.title')}
						active={featuresVisible}
						granularity="word"
						delay={180}
						step={40}
					/>
				</h2>
			</div>
			<p class="text-sm leading-relaxed text-fg-2">
				<SemanticReveal
					text={t('home.features.bindings.desc')}
					active={featuresVisible}
					granularity="word"
					delay={260}
					step={24}
				/>
			</p>
		</div>

		<div class="space-y-2.5">
			<div class="flex items-center gap-2.5">
				<span
					class="reveal-block inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-fg-2"
					class:is-visible={featuresVisible}
					style="--rb-delay: 280ms; --rb-dur: 500ms;"
				>
					<ShieldCheck size={14} aria-hidden="true" />
				</span>
				<h2 class="text-sm font-semibold text-fg">
					<SemanticReveal
						text={t('home.features.gateway.title')}
						active={featuresVisible}
						granularity="word"
						delay={320}
						step={40}
					/>
				</h2>
			</div>
			<p class="text-sm leading-relaxed text-fg-2">
				<SemanticReveal
					text={t('home.features.gateway.desc')}
					active={featuresVisible}
					granularity="word"
					delay={400}
					step={24}
				/>
			</p>
		</div>
	</section>

	<!-- Scrollable alternating editorial walkthrough (virtual viewport triggered per block) -->
	<HowItWorksDemo headerReady={heroReady} />

	<!-- Closing CTA with oversized radial "Ready?" display watermark -->
	<section
		class="flex flex-col justify-between gap-6 py-4 sm:gap-8 sm:py-14 lg:flex-row lg:items-end"
		use:virtualViewport={{ onEnter: () => (closingVisible = true) }}
	>
		<div class="relative max-w-2xl">
			<span
				class="reveal-block display-watermark-wide pointer-events-none absolute top-0 left-0 pb-[0.32em] select-none text-[5rem] font-black leading-[0.82] tracking-tighter sm:text-[7rem] lg:text-[8.25rem]"
				class:is-visible={closingVisible}
				style="--rb-delay: 0ms; --rb-dur: 700ms;"
				aria-hidden="true"
			>
				Ready?
			</span>

			<div class="relative z-10 pt-11 pl-8 sm:pt-16 sm:pl-24 lg:pt-[4.75rem] lg:pl-28">
				<h2 class="text-2xl font-semibold tracking-tight text-fg sm:text-3xl">
					<SemanticReveal
						text={t('home.closing.title')}
						active={closingVisible}
						granularity="char"
						delay={120}
						step={45}
					/>
				</h2>
				<p class="mt-2.5 text-sm leading-relaxed text-fg-2 sm:text-base">
					<SemanticReveal
						text={t('home.closing.subtitle')}
						active={closingVisible}
						granularity="word"
						delay={340}
						step={26}
					/>
				</p>
			</div>
		</div>

		<div
			class="reveal-block flex shrink-0 flex-col pl-8 sm:items-start sm:pl-24 lg:items-end lg:pl-0"
			class:is-visible={closingVisible}
			style="--rb-delay: 480ms; --rb-dur: 640ms;"
		>
			{#if me}
				<a
					class="btn-primary min-h-[54px] rounded-xl px-5 text-base font-semibold sm:min-w-[232px] sm:px-7"
					href="/account"
				>
					<span>{t('home.enterAccount')}</span>
					<ArrowRight size={18} aria-hidden="true" />
				</a>
			{:else}
				<a
					class="btn-primary min-h-[54px] rounded-xl px-5 text-base font-semibold sm:min-w-[232px] sm:px-7"
					href="/login"
				>
					<span>{t('home.closing.cta')}</span>
					<ArrowRight size={18} aria-hidden="true" />
				</a>
			{/if}
		</div>
	</section>
</div>

<style>
	@media (prefers-reduced-motion: no-preference) {
		.scroll-cue-arrows {
			animation: scroll-cue-bob 2.2s ease-in-out infinite;
		}
		.scroll-cue-a {
			animation: scroll-cue-pulse 2.2s ease-in-out infinite;
		}
		.scroll-cue-b {
			animation: scroll-cue-pulse 2.2s ease-in-out 0.28s infinite;
		}
	}

	@keyframes scroll-cue-bob {
		0%,
		100% {
			transform: translateY(0);
		}
		50% {
			transform: translateY(8px);
		}
	}

	@keyframes scroll-cue-pulse {
		0%,
		100% {
			opacity: 0.45;
		}
		50% {
			opacity: 1;
		}
	}
</style>
