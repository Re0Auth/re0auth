<script lang="ts">
	import {
		AppWindow,
		ArrowRight,
		Bot,
		CheckCircle2,
		Key,
		KeyRound,
		Link,
		Lock,
		Pause,
		Play,
		ShieldCheck,
		Star
	} from 'lucide-svelte';
	import ProviderIcon from '#lib/components/ui/ProviderIcon.svelte';
	import SemanticReveal from '#lib/components/ui/SemanticReveal.svelte';
	import StatusBadge from '#lib/components/ui/StatusBadge.svelte';
	import { t } from '#lib/i18n.ts';
	import { virtualViewport } from '#lib/viewport.ts';

	interface StepBlock {
		id: 'signin' | 'bind' | 'authorize' | 'query';
		num: string;
		title: string;
		desc: string;
		points: [string, string];
		urls: string[];
	}

	const steps = $derived<StepBlock[]>([
		{
			id: 'signin',
			num: '1',
			title: t('home.howto.stepTitle.signin'),
			desc: t('home.howto.steps.signin'),
			points: [t('home.howto.points.signin.1'), t('home.howto.points.signin.2')],
			urls: [
				're0auth.example/login',
				'github.com/login/oauth/authorize',
				're0auth.example/account'
			]
		},
		{
			id: 'bind',
			num: '2',
			title: t('home.howto.stepTitle.bind'),
			desc: t('home.howto.steps.bind'),
			points: [t('home.howto.points.bind.1'), t('home.howto.points.bind.2')],
			urls: ['re0auth.example/account?tab=bindings']
		},
		{
			id: 'authorize',
			num: '3',
			title: t('home.howto.stepTitle.authorize'),
			desc: t('home.howto.steps.authorize'),
			points: [t('home.howto.points.authorize.1'), t('home.howto.points.authorize.2')],
			urls: ['re0auth.example/device']
		},
		{
			id: 'query',
			num: '4',
			title: t('home.howto.stepTitle.query'),
			desc: t('home.howto.steps.query'),
			points: [t('home.howto.points.query.1'), t('home.howto.points.query.2')],
			urls: [t('home.demo.botChannel')]
		}
	]);

	const sampleScores = [
		{ title: "Rrhar'il", diff: 'AT 16', acc: '99.84%', grade: 'φ' },
		{ title: 'Distorted Fate', diff: 'IN 15', acc: '99.62%', grade: 'V' },
		{ title: 'Igallta', diff: 'AT 16', acc: '99.15%', grade: 'V' }
	] as const;

	const demoDeviceChars = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'] as const;

	interface Props {
		headerReady?: boolean;
	}

	let { headerReady = false }: Props = $props();

	let visibleSteps = $state<Record<string, boolean>>({});
	let playingSteps = $state<Record<string, boolean>>({});
	let userPaused = $state(false);

	function revealStep(id: string): void {
		if (visibleSteps[id]) return;
		visibleSteps = { ...visibleSteps, [id]: true };
	}

	function setStepPlaying(id: string, playing: boolean): void {
		if (Boolean(playingSteps[id]) === playing) return;
		playingSteps = { ...playingSteps, [id]: playing };
	}
</script>

{#snippet virtualCursor(variant: 'signin' | 'bind' | 'authorize' | 'query')}
	<div class="vcursor vcursor-{variant} pointer-events-none absolute z-30" aria-hidden="true">
		<span class="vcursor-ripple vcursor-ripple-{variant}"></span>
		<svg
			class="vcursor-pointer vcursor-pointer-{variant}"
			width="22"
			height="22"
			viewBox="0 0 22 22"
			fill="none"
		>
			<path
				d="M3.2 2.2 L4.9 17.2 C5.1 18.4 6.4 18.9 7.2 18.0 C9.4 15.6 12.4 14.3 15.9 13.9 C17.1 13.8 17.6 12.4 16.7 11.7 Z"
				fill="#09090b"
				stroke="#ffffff"
				stroke-width="3"
				stroke-linejoin="round"
				paint-order="stroke fill"
			/>
		</svg>
	</div>
{/snippet}

<section id="how-it-works" class="scroll-mt-20 pt-10 sm:pt-16 lg:pt-20" aria-label={t('home.howto.title')}>
	<!-- Section Header with oversized "?" radial watermark (follows hero entrance) -->
	<div class="relative max-w-2xl pb-10 sm:pb-12">
		<span
			class="reveal-block display-watermark pointer-events-none absolute top-0 left-0 select-none text-[6.75rem] font-black leading-[0.82] tracking-tighter sm:text-[8.5rem]"
			class:is-visible={headerReady}
			style="--rb-delay: 720ms; --rb-dur: 680ms;"
			aria-hidden="true"
		>
			?
		</span>

		<div class="relative z-10 pt-14 pl-10 sm:pt-[4.25rem] sm:pl-12 lg:pt-[4.5rem] lg:pl-14">
			<h2 class="text-3xl font-bold tracking-tight text-fg sm:text-4xl lg:text-5xl">
				<SemanticReveal
					text={t('home.howto.title')}
					active={headerReady}
					granularity="char"
					delay={820}
					step={60}
				/>
			</h2>
		</div>
	</div>

	<div class="flex justify-end pb-4">
		<button
			type="button"
			class="inline-flex items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 py-1.5 text-xs text-fg-2 transition-colors hover:border-border-strong hover:text-fg"
			aria-pressed={userPaused}
			onclick={() => (userPaused = !userPaused)}
		>
			{#if userPaused}
				<Play size={12} aria-hidden="true" />
			{:else}
				<Pause size={12} aria-hidden="true" />
			{/if}
			<span>{userPaused ? t('home.howto.resume') : t('home.howto.pause')}</span>
		</button>
	</div>

	<!-- Borderless alternating left/right editorial blocks separated by hairline rules -->
	<div class="divide-y divide-border/70 border-y border-border/70">
		{#each steps as step, index (step.id)}
			{@const reversed = index % 2 === 1}
			{@const shown = Boolean(visibleSteps[step.id])}
			{@const playing = Boolean(playingSteps[step.id])}
			<article
				class="flex items-center py-10 max-sm:text-pretty sm:min-h-[66vh] sm:py-28 lg:min-h-[74vh] lg:py-32"
				aria-labelledby="howto-step-{step.id}"
				use:virtualViewport={{
					onEnter: () => revealStep(step.id),
					onChange: (inView) => setStepPlaying(step.id, inView)
				}}
			>
				<div class="grid w-full grid-cols-1 gap-6 sm:gap-10 lg:grid-cols-12 lg:items-center lg:gap-14">
					<!-- Text explanation side with giant radial-fading solid numeral -->
					<div class="lg:col-span-5 {reversed ? 'lg:order-2' : 'lg:order-1'}">
						<div class="relative">
							<span
								class="reveal-block display-watermark pointer-events-none absolute top-0 left-0 select-none text-[6rem] font-black leading-[0.82] tracking-tighter sm:text-[7.25rem]"
								class:is-visible={shown}
								style="--rb-delay: 0ms; --rb-dur: 680ms;"
								aria-hidden="true"
							>
								{step.num}
							</span>

							<div class="relative z-10 pt-11 pl-8 sm:pt-14 sm:pl-10">
								<h3
									id="howto-step-{step.id}"
									class="text-xl font-semibold tracking-tight text-fg max-sm:text-balance sm:text-2xl"
								>
									<SemanticReveal
										text={step.title}
										active={shown}
										granularity="word"
										delay={100}
										step={42}
									/>
								</h3>

								<p class="mt-2.5 text-sm leading-relaxed text-fg-2 sm:text-[15px]">
									<SemanticReveal
										text={step.desc}
										active={shown}
										granularity="word"
										delay={260}
										step={26}
									/>
								</p>
							</div>
						</div>

						<ul class="mt-4 divide-y divide-border/60 border-t border-border/60 sm:mt-6">
							{#each step.points as point, pIdx (point)}
								<li
									class="flex items-baseline gap-3 py-2.5 text-[13px] leading-relaxed text-fg-2 sm:py-3 sm:text-[13.5px]"
								>
									<span class="mono shrink-0 text-[11px] text-fg-3">{pIdx + 1}</span>
									<SemanticReveal
										text={point}
										active={shown}
										granularity="word"
										delay={400 + pIdx * 130}
										step={22}
									/>
								</li>
							{/each}
						</ul>
					</div>

					<!-- Animated walkthrough side (plays only while inside the virtual visual viewport) -->
					<div
						class="demo-stage reveal-block lg:col-span-7 {reversed ? 'lg:order-1' : 'lg:order-2'}"
						class:is-visible={shown}
						class:has-entered={shown}
						class:is-playing={playing && !userPaused}
						style="--rb-delay: 240ms; --rb-dur: 720ms;"
						aria-hidden="true"
					>
						<div
							class="relative flex min-h-[280px] flex-col overflow-hidden rounded-xl border border-border bg-surface shadow-xs sm:min-h-[364px] lg:min-h-[384px]"
						>
							<!-- Mini window bar -->
							<div
								class="relative flex items-center justify-between gap-3 border-b border-border/80 bg-bg/70 px-2.5 py-2 sm:px-4 sm:py-2.5"
							>
								<div class="hidden items-center gap-1.5 min-[380px]:flex" aria-hidden="true">
									<span class="h-2.5 w-2.5 rounded-full bg-border-strong/80"></span>
									<span class="h-2.5 w-2.5 rounded-full bg-border-strong/80"></span>
									<span class="h-2.5 w-2.5 rounded-full bg-border-strong/80"></span>
								</div>
								<div
									class="mono relative min-w-0 flex-1 overflow-hidden rounded-md border border-border/80 bg-surface px-3 py-1 text-center text-[11px] text-fg-2"
								>
									{#if step.urls.length === 3}
										<span class="url3-a block truncate">{step.urls[0]}</span>
										<span class="url3-b absolute inset-x-3 top-1 truncate">{step.urls[1]}</span>
										<span class="url3-c absolute inset-x-3 top-1 truncate">{step.urls[2]}</span>
									{:else}
										<span class="block truncate">{step.urls[0]}</span>
									{/if}
								</div>
								<div class="hidden w-10 sm:block" aria-hidden="true"></div>
								{#if step.id === 'signin'}
									<span
										class="nav-progress-3 pointer-events-none absolute inset-x-0 bottom-0 h-[2px] origin-left bg-link"
										aria-hidden="true"
									></span>
								{:else if step.id === 'authorize'}
									<span
										class="nav-progress-2 pointer-events-none absolute inset-x-0 bottom-0 h-[2px] origin-left bg-link"
										aria-hidden="true"
									></span>
								{/if}
							</div>

							<!-- Stage canvas -->
							<div class="relative flex flex-1 items-center justify-center bg-bg/40 p-3 sm:p-7">
								<div class="stage-grid pointer-events-none absolute inset-0" aria-hidden="true"></div>

								<div
									class="relative z-10 w-full {step.id === 'authorize'
										? 'max-w-[492px]'
										: 'max-w-[430px]'}"
								>
									{#if step.id === 'signin'}
										<!-- Step 1: 3-phase flow: Login -> External IdP OAuth Intermediate Page -> Account Console -->
										<div class="relative min-h-[230px]">
											<!-- Phase 1: Re0Auth Login Selector -->
											<div class="scene3-a absolute inset-0 flex items-center justify-center">
												<div class="surface-card w-full max-w-[344px] space-y-3.5 p-4 shadow-sm">
													<div class="flex items-center gap-2.5">
														<span
															class="flex h-7 w-7 items-center justify-center rounded-md bg-primary text-primary-fg"
														>
															<KeyRound size={13} strokeWidth={2.2} aria-hidden="true" />
														</span>
														<div>
															<div class="text-sm font-semibold text-fg">{t('login.title')}</div>
															<div class="text-[11px] text-fg-3">{t('home.demo.loginSubtitle')}</div>
														</div>
													</div>

													<div class="grid gap-2">
														<div
															class="loop3-btn-login flex items-center justify-between rounded-lg border border-border bg-surface px-3 py-2 text-xs font-medium text-fg"
														>
															<span class="flex items-center gap-2.5">
																<ProviderIcon provider="github" size={15} />
																<span>{t('login.continueWith', { provider: 'GitHub' })}</span>
															</span>
															<ArrowRight size={13} class="text-fg-3" aria-hidden="true" />
														</div>

														<div
															class="flex items-center justify-between rounded-lg border border-border bg-surface px-3 py-2 text-xs font-medium text-fg-2 opacity-65"
														>
															<span class="flex items-center gap-2.5">
																<ProviderIcon provider="discord" size={15} />
																<span>{t('login.continueWith', { provider: 'Discord' })}</span>
															</span>
															<ArrowRight size={13} class="text-fg-3" aria-hidden="true" />
														</div>
													</div>
												</div>
											</div>

											<!-- Phase 2: External IdP Authorization Intermediate Page -->
											<div class="scene3-b absolute inset-0 flex items-center justify-center">
												<div class="surface-card w-full max-w-[356px] space-y-3.5 p-4 shadow-sm">
													<div class="flex items-center justify-center gap-2.5 pt-0.5">
														<span
															class="flex h-8 w-8 items-center justify-center rounded-full border border-border bg-bg text-fg"
														>
															<ProviderIcon provider="github" size={16} />
														</span>
														<span class="mono text-xs text-fg-3">↔</span>
														<span
															class="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-fg"
														>
															<KeyRound size={15} strokeWidth={2.2} aria-hidden="true" />
														</span>
													</div>

													<div class="text-center">
														<div class="text-sm font-semibold text-fg">{t('home.demo.idpTitle')}</div>
														<p class="mt-0.5 text-[11px] leading-relaxed text-fg-2">
															{t('home.demo.idpDesc')}
														</p>
													</div>

													<div class="flex items-center justify-center gap-1.5">
														<span
															class="rounded border border-border bg-bg px-2 py-0.5 text-[10px] text-fg-2"
														>
															{t('home.demo.permProfile')}
														</span>
													</div>

													<div
														class="loop3-btn-idp flex h-8 w-full items-center justify-center rounded-lg bg-primary text-xs font-medium text-primary-fg"
													>
														{t('home.demo.idpApprove')}
													</div>
												</div>
											</div>

											<!-- Phase 3: Re0Auth Personal Console (/account) -->
											<div class="scene3-c surface-card overflow-hidden shadow-sm">
												<div class="flex items-center justify-between px-3.5 pt-3 pb-2">
													<div class="flex items-center gap-2">
														<span class="h-2 w-2 rounded-full bg-success" aria-hidden="true"></span>
														<span class="text-xs font-semibold text-fg">Alice</span>
														<span class="text-[11px] text-fg-3">{t('site.nav.account')}</span>
													</div>
													<span class="rounded border border-border bg-bg px-1.5 py-0.5 text-[10px] text-fg-3">
														{t('site.nav.signOut')}
													</span>
												</div>

												<div class="flex items-center gap-3 border-b border-border px-3.5 text-[11px]">
													<span
														class="inline-flex items-center gap-1 border-b-2 border-fg py-1.5 font-medium text-fg"
													>
														<AppWindow size={11} aria-hidden="true" />
														<span>{t('account.tabs.authorizations')}</span>
														<span class="rounded bg-surface-2 px-1 text-[10px] text-fg-2">2</span>
													</span>
													<span class="inline-flex items-center gap-1 py-1.5 text-fg-3">
														<Link size={11} aria-hidden="true" />
														<span>{t('account.tabs.bindings')}</span>
														<span class="rounded bg-surface-2 px-1 text-[10px] text-fg-3">3</span>
													</span>
													<span class="hidden py-1.5 text-fg-3 sm:inline">
														{t('account.tabs.security')}
													</span>
												</div>

												<div class="divide-y divide-border/80">
													<div class="flex items-center justify-between gap-2 px-3.5 py-2.5">
														<div class="min-w-0">
															<div class="truncate text-xs font-medium text-fg">
																{t('home.demo.botName')}
															</div>
															<div class="mt-1 flex flex-wrap gap-1">
																<span
																	class="rounded border border-border bg-bg px-1.5 py-0.5 text-[10px] text-fg-2"
																>
																	{t('home.demo.permProfile')}
																</span>
																<span
																	class="rounded border border-border bg-bg px-1.5 py-0.5 text-[10px] text-fg-2"
																>
																	{t('home.demo.permPhiScore')}
																</span>
															</div>
														</div>
														<span
															class="shrink-0 rounded border border-danger/30 bg-danger/8 px-2 py-0.5 text-[10px] font-medium text-danger"
														>
															{t('common.revoke')}
														</span>
													</div>

													<div class="flex items-center justify-between gap-2 px-3.5 py-2.5">
														<div class="min-w-0">
															<div class="truncate text-xs font-medium text-fg">MaiScore Web</div>
															<div class="mt-1 flex flex-wrap gap-1">
																<span
																	class="rounded border border-border bg-bg px-1.5 py-0.5 text-[10px] text-fg-2"
																>
																	{t('home.demo.permMaiScore')}
																</span>
															</div>
														</div>
														<span
															class="shrink-0 rounded border border-danger/30 bg-danger/8 px-2 py-0.5 text-[10px] font-medium text-danger"
														>
															{t('common.revoke')}
														</span>
													</div>
												</div>
											</div>
											{@render virtualCursor('signin')}
										</div>
									{:else if step.id === 'bind'}
										<!-- Step 2: Bind upstream loop -->
										<div class="relative">
										<div class="surface-card overflow-hidden shadow-sm">
											<div
												class="flex items-center justify-between border-b border-border bg-bg px-3.5 py-2.5"
											>
												<span class="text-xs font-semibold text-fg">
													{t('account.tabs.bindings')}
												</span>
												<span class="inline-flex items-center gap-1 text-[11px] text-fg-3">
													<Lock size={11} class="text-link" aria-hidden="true" />
													<span>{t('home.demo.encryptedVault')}</span>
												</span>
											</div>

											<div class="divide-y divide-border">
												<div class="flex items-center justify-between gap-2 px-3.5 py-3">
													<div class="min-w-0">
														<div class="flex items-center gap-1.5">
															<span class="text-xs font-semibold text-fg">PhiHub</span>
															<span
																class="inline-flex items-center gap-0.5 rounded border border-blue-500/30 bg-blue-500/10 px-1 py-0.5 text-[10px] font-medium text-link"
															>
																<Star size={9} aria-hidden="true" />
																{t('home.demo.defaultTag')}
															</span>
														</div>
														<div class="mono mt-0.5 text-[11px] text-fg-3">
															Alice_Phi · RKS 16.24
														</div>
													</div>
													<StatusBadge status="active" />
												</div>

												<div
													class="loop-row-highlight flex items-center justify-between gap-2 px-3.5 py-3"
												>
													<div class="min-w-0">
														<div class="flex items-center gap-1.5">
															<span class="text-xs font-semibold text-fg">LXNS</span>
															<span class="loop-late mono text-[10px] text-fg-3">lx_884210</span>
														</div>
														<div class="mono mt-0.5 flex items-center gap-1 text-[11px] text-fg-3">
															<Key size={10} class="text-link" aria-hidden="true" />
															<span class="loop-token">••••••••••••••••</span>
														</div>
													</div>
													<div class="loop-banner">
														<StatusBadge status="active" label={t('home.demo.boundNow')} />
													</div>
												</div>
											</div>
										</div>
										{@render virtualCursor('bind')}
										</div>
									{:else if step.id === 'authorize'}
										<!-- Step 3: Matches the redesigned /device split flow (OTP entry -> Split review -> In-place right approval) -->
										<div class="relative min-h-[224px]">
											<!-- Stage 1: Borderless Split OTP Code Entry -->
											<div class="dev-stage-entry absolute inset-0 flex items-center">
												<div
													class="grid w-full grid-cols-1 items-center gap-4 sm:grid-cols-[minmax(0,0.82fr)_minmax(0,1.18fr)] sm:gap-0"
												>
													<div class="text-center sm:pr-5 sm:text-left">
														<div class="text-sm font-bold tracking-tight text-fg sm:text-base">
															{t('device.title')}
														</div>
														<p
															class="mt-1 whitespace-pre-line text-[10.5px] leading-relaxed text-fg-2"
														>
															{t('device.subtitle')}
														</p>
													</div>

													<div class="sm:border-l sm:border-border/80 sm:py-2 sm:pl-5">
														<div class="flex items-center gap-1">
															{#each demoDeviceChars as ch, idx (idx)}
																<div
																	class="mono relative flex h-8 flex-1 items-center justify-center rounded-md border-[1.5px] border-zinc-400/90 bg-white text-xs font-semibold text-fg shadow-xs dark:border-zinc-500/85 dark:bg-zinc-800/85"
																>
																	<span class="dev-otp-char dev-otp-c{idx}">{ch}</span>
																</div>
																{#if idx === 3}
																	<span
																		class="mx-0.5 h-[2px] w-1.5 shrink-0 rounded-full bg-fg-2"
																		aria-hidden="true"
																	></span>
																{/if}
															{/each}
														</div>
													</div>
												</div>
											</div>

											<!-- Stage 2 & 3: Anchored Left (Code + App) | In-Place Right (Scopes -> Approved) -->
											<div class="dev-stage-review flex items-center sm:absolute sm:inset-0">
												<div
													class="grid w-full grid-cols-1 items-center gap-3 sm:grid-cols-[minmax(0,0.88fr)_minmax(0,1.12fr)] sm:gap-0"
												>
													<!-- Left column stays fixed across approval -->
													<div class="space-y-2.5 sm:pr-4">
														<div class="text-sm font-bold tracking-tight text-fg">
															{t('device.title')}
														</div>

														<div
															class="flex items-center justify-between rounded-md border border-border bg-surface px-2.5 py-1.5"
														>
															<span class="text-[10px] font-medium text-fg-2">
																{t('device_code_label')}
															</span>
															<span class="mono text-[11px] font-semibold tracking-widest text-fg">
																ABCD-EFGH
															</span>
														</div>

														<div
															class="flex items-center gap-2 rounded-md border border-border bg-bg/90 p-2"
														>
															<span
																class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-fg-2"
															>
																<AppWindow size={13} aria-hidden="true" />
															</span>
															<div class="min-w-0">
																<div class="truncate text-[11px] font-semibold text-fg">
																	{t('home.demo.botName')}
																</div>
																<div class="truncate text-[9.5px] text-fg-3">phibot.dev</div>
															</div>
														</div>
													</div>

													<!-- Right column swaps in-place from Scopes -> Approved -->
													<div class="relative min-h-32 sm:min-h-[164px] sm:border-l sm:border-border/80 sm:pl-4">
														<!-- Right A: Requested Permissions + Deny/Approve -->
														<div
															class="dev-right-scopes flex flex-col justify-center space-y-2.5 sm:absolute sm:inset-0 sm:pl-4"
														>
															<div>
																<div
																	class="mb-1.5 text-[9.5px] font-medium tracking-wider text-fg-3 uppercase"
																>
																	{t('consent.scopesTitle')}
																</div>
																<div
																	class="divide-y divide-border overflow-hidden rounded-md border border-border bg-surface text-[10.5px]"
																>
																	<div class="flex items-center gap-2 px-2.5 py-1.5 text-fg">
																		<CheckCircle2
																			size={11}
																			class="shrink-0 text-success"
																			aria-hidden="true"
																		/>
																		<span class="truncate">{t('home.demo.permProfile')}</span>
																	</div>
																	<div class="flex items-center gap-2 px-2.5 py-1.5 text-fg">
																		<CheckCircle2
																			size={11}
																			class="shrink-0 text-success"
																			aria-hidden="true"
																		/>
																		<span class="truncate">{t('home.demo.permPhiScore')}</span>
																	</div>
																</div>
															</div>

															<div class="grid grid-cols-2 gap-1.5">
																<div
																	class="flex h-7 items-center justify-center rounded-md border border-border bg-surface text-[10.5px] font-medium text-fg-2"
																>
																	{t('device.deny')}
																</div>
																<div
																	class="loop-btn-primary flex h-7 items-center justify-center rounded-md bg-primary text-[10.5px] font-medium text-primary-fg"
																>
																	{t('device.approve')}
																</div>
															</div>
														</div>

														<!-- Right B: In-place Approved confirmation (no extra button) -->
														<div
															class="dev-right-approved absolute inset-0 flex flex-col items-center justify-center space-y-2 text-center sm:pl-4"
														>
															<div
																class="flex h-10 w-10 items-center justify-center rounded-full bg-emerald-500/12 text-success"
															>
																<CheckCircle2 size={20} aria-hidden="true" />
															</div>
															<div>
																<div class="text-xs font-semibold text-fg">
																	{t('device.approvedTitle')}
																</div>
																<p class="mt-1 text-[10.5px] leading-relaxed text-fg-2">
																	{t('device.approvedDesc')}
																</p>
															</div>
														</div>
													</div>
												</div>
											</div>
											{@render virtualCursor('authorize')}
										</div>
									{:else}
										<!-- Step 4: Downstream Bot / App perspective (/b30 chat reply) -->
										<div class="relative">
										<div class="surface-card space-y-3 p-3 shadow-sm sm:p-4">
											<!-- Player sends /b30 slash command -->
											<div class="flex items-center justify-between gap-2">
												<div class="flex items-center gap-2">
													<span
														class="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-border bg-bg text-[11px] font-semibold text-fg"
													>
														A
													</span>
													<span class="text-xs font-medium text-fg">Alice</span>
													<code
														class="loop-cmd-pill mono rounded-md border border-link/35 bg-link/10 px-2 py-0.5 text-[11px] font-medium text-link"
													>
														/b30
													</code>
												</div>
												<span class="mono text-[10px] text-fg-3">just now</span>
											</div>

											<!-- Bot reply card -->
											<div class="loop-banner space-y-2.5 border-l-2 border-link/60 pl-2 sm:pl-3">
												<div class="flex items-center justify-between gap-2 max-sm:flex-wrap max-sm:gap-y-1">
													<div class="flex items-center gap-1.5">
														<span
															class="flex h-5 w-5 items-center justify-center rounded-md bg-primary text-primary-fg"
														>
															<Bot size={11} aria-hidden="true" />
														</span>
														<span class="text-xs font-semibold text-fg">PhiBot</span>
														<span
															class="mono rounded bg-surface-2 px-1 py-0.5 text-[9px] font-medium text-fg-2"
														>
															APP
														</span>
													</div>
													<span class="text-[10px] text-fg-3">{t('home.demo.botQuerying')}</span>
												</div>

												<!-- Mini B30 score embed -->
												<div class="rounded-lg border border-border bg-bg p-2.5">
													<div class="flex items-baseline justify-between gap-2 pb-2">
														<span class="text-xs font-semibold text-fg">Alice_Phi</span>
														<span class="mono text-xs font-semibold text-link">RKS 16.24</span>
													</div>

													<div class="grid gap-1.5 sm:grid-cols-3">
														{#each sampleScores as score (score.title)}
															<div
																class="rounded-md border border-border/80 bg-surface px-2 py-1.5 max-sm:grid max-sm:grid-cols-[minmax(0,1fr)_3rem_2.5rem] max-sm:items-center max-sm:gap-2"
															>
																<div class="truncate text-[11px] font-medium text-fg sm:text-[10px]">
																	{score.title}
																</div>
																<div class="mono flex items-center justify-between text-[10px] text-fg-3 sm:mt-0.5 sm:text-[9px]">
																	<span>{score.diff}</span>
																	<span class="font-semibold text-success">{score.grade}</span>
																</div>
																<div class="mono text-[10px] text-fg-2 max-sm:text-right sm:mt-0.5">{score.acc}</div>
															</div>
														{/each}
													</div>
												</div>

												<div class="flex items-center gap-1.5 text-[10px] text-fg-3">
													<ShieldCheck size={12} class="shrink-0 text-success" aria-hidden="true" />
													<span>{t('home.demo.botFooter')}</span>
												</div>
											</div>
										</div>
										{@render virtualCursor('query')}
										</div>
									{/if}
								</div>
							</div>
						</div>
					</div>
				</div>
			</article>
		{/each}
	</div>
</section>

<style>
	.stage-grid {
		background-image:
			linear-gradient(
				to right,
				color-mix(in oklch, var(--border) 38%, transparent) 1px,
				transparent 1px
			),
			linear-gradient(
				to bottom,
				color-mix(in oklch, var(--border) 38%, transparent) 1px,
				transparent 1px
			);
		background-size: 28px 28px;
		mask-image: radial-gradient(ellipse 80% 75% at 50% 50%, black 20%, transparent 90%);
	}

	/* Default static state (prefers-reduced-motion: reduce shows final end state) */
	.dev-stage-entry,
	.dev-right-scopes,
	.scene3-a,
	.scene3-b,
	.url3-a,
	.url3-b,
	.nav-progress-3,
	.nav-progress-2,
	.vcursor {
		opacity: 0;
	}
	.dev-stage-review,
	.dev-right-approved,
	.scene3-c,
	.url3-c {
		opacity: 1;
	}

	.vcursor {
		will-change: left, top, opacity;
	}
	.vcursor-pointer {
		display: block;
		transform-origin: 3.2px 2.2px;
		filter: drop-shadow(0 3px 6px rgb(0 0 0 / 0.4));
	}
	.vcursor-ripple {
		position: absolute;
		left: 3.2px;
		top: 2.2px;
		width: 24px;
		height: 24px;
		margin-left: -12px;
		margin-top: -12px;
		border-radius: 9999px;
		border: 2px solid var(--accent);
		background: color-mix(in oklch, var(--accent) 20%, transparent);
		opacity: 0;
		transform: scale(0.25);
	}

	@media (prefers-reduced-motion: no-preference) {
		/* Before first entry into virtual viewport, hold cleanly on initial phase */
		.demo-stage:not(.has-entered) .scene3-a,
		.demo-stage:not(.has-entered) .url3-a,
		.demo-stage:not(.has-entered) .dev-stage-entry {
			opacity: 1;
		}
		.demo-stage:not(.has-entered) .scene3-b,
		.demo-stage:not(.has-entered) .scene3-c,
		.demo-stage:not(.has-entered) .url3-b,
		.demo-stage:not(.has-entered) .url3-c,
		.demo-stage:not(.has-entered) .dev-stage-review,
		.demo-stage:not(.has-entered) .dev-otp-char,
		.demo-stage:not(.has-entered) .loop-late,
		.demo-stage:not(.has-entered) .loop-banner {
			opacity: 0;
		}

		/* Start animations only once the step enters the virtual viewport; pause whenever it leaves */
		.demo-stage.has-entered .scene3-a {
			animation: kf-scene3-a 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .scene3-b {
			animation: kf-scene3-b 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .scene3-c {
			animation: kf-scene3-c 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .url3-a {
			animation: kf-url3-a 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .url3-b {
			animation: kf-url3-b 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .url3-c {
			animation: kf-url3-c 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop3-btn-login {
			animation: kf-btn3-login 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop3-btn-idp {
			animation: kf-btn3-idp 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .nav-progress-3 {
			animation: kf-nav-progress-3 8.8s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .nav-progress-2 {
			animation: kf-nav-progress-2 9.2s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}

		.demo-stage.has-entered .dev-stage-entry {
			animation: kf-dev-entry 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-stage-review {
			animation: kf-dev-review 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-right-scopes {
			animation: kf-dev-right-scopes 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-right-approved {
			animation: kf-dev-right-approved 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop-btn-primary {
			animation: kf-btn-primary 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c0 {
			animation: kf-otp-c0 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c1 {
			animation: kf-otp-c1 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c2 {
			animation: kf-otp-c2 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c3 {
			animation: kf-otp-c3 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c4 {
			animation: kf-otp-c4 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c5 {
			animation: kf-otp-c5 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c6 {
			animation: kf-otp-c6 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .dev-otp-c7 {
			animation: kf-otp-c7 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		.demo-stage.has-entered .loop-row-highlight {
			animation: kf-row-highlight 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop-token {
			display: inline-block;
			overflow: hidden;
			vertical-align: bottom;
			animation: kf-token-type 5.4s steps(16, end) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop-late {
			animation: kf-reveal-early 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop-banner {
			animation: kf-reveal-banner 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .loop-cmd-pill {
			animation: kf-cmd-click 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		/* Virtual cursor choreography (synced 1:1 with each step's loop) */
		.demo-stage.has-entered .vcursor-signin {
			animation: kf-vcursor-signin 8.8s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-pointer-signin {
			animation: kf-vpointer-signin 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-ripple-signin {
			animation: kf-vripple-signin 8.8s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		.demo-stage.has-entered .vcursor-bind {
			animation: kf-vcursor-bind 5.4s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-pointer-bind {
			animation: kf-vpointer-bind 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-ripple-bind {
			animation: kf-vripple-bind 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		.demo-stage.has-entered .vcursor-authorize {
			animation: kf-vcursor-authorize 9.2s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-pointer-authorize {
			animation: kf-vpointer-authorize 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-ripple-authorize {
			animation: kf-vripple-authorize 9.2s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		.demo-stage.has-entered .vcursor-query {
			animation: kf-vcursor-query 5.4s cubic-bezier(0.22, 1, 0.36, 1) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-pointer-query {
			animation: kf-vpointer-query 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}
		.demo-stage.has-entered .vcursor-ripple-query {
			animation: kf-vripple-query 5.4s var(--ease-out) infinite;
			animation-play-state: paused;
		}

		/* Resume all animations strictly while inside the virtual visual viewport */
		.demo-stage.is-playing .scene3-a,
		.demo-stage.is-playing .scene3-b,
		.demo-stage.is-playing .scene3-c,
		.demo-stage.is-playing .url3-a,
		.demo-stage.is-playing .url3-b,
		.demo-stage.is-playing .url3-c,
		.demo-stage.is-playing .loop3-btn-login,
		.demo-stage.is-playing .loop3-btn-idp,
		.demo-stage.is-playing .nav-progress-3,
		.demo-stage.is-playing .nav-progress-2,
		.demo-stage.is-playing .dev-stage-entry,
		.demo-stage.is-playing .dev-stage-review,
		.demo-stage.is-playing .dev-right-scopes,
		.demo-stage.is-playing .dev-right-approved,
		.demo-stage.is-playing .dev-otp-char,
		.demo-stage.is-playing .loop-btn-primary,
		.demo-stage.is-playing .loop-row-highlight,
		.demo-stage.is-playing .loop-token,
		.demo-stage.is-playing .loop-late,
		.demo-stage.is-playing .loop-banner,
		.demo-stage.is-playing .loop-cmd-pill,
		.demo-stage.is-playing .vcursor,
		.demo-stage.is-playing .vcursor-pointer,
		.demo-stage.is-playing .vcursor-ripple {
			animation-play-state: running;
		}
	}

	/* ---- 3-Phase Step 1 Keyframes (8.8s): Continuous Left-to-Right Browser Redirect Flow ---- */
	@keyframes kf-nav-progress-3 {
		0%,
		19% {
			opacity: 0;
			transform: scaleX(0);
		}
		20% {
			opacity: 1;
			transform: scaleX(0.08);
		}
		27% {
			opacity: 1;
			transform: scaleX(1);
		}
		30%,
		51% {
			opacity: 0;
			transform: scaleX(1);
		}
		51.1% {
			opacity: 0;
			transform: scaleX(0);
		}
		52% {
			opacity: 1;
			transform: scaleX(0.08);
		}
		59% {
			opacity: 1;
			transform: scaleX(1);
		}
		62%,
		100% {
			opacity: 0;
			transform: scaleX(1);
		}
	}

	@keyframes kf-nav-progress-2 {
		0%,
		22.5% {
			opacity: 0;
			transform: scaleX(0);
		}
		23.5% {
			opacity: 1;
			transform: scaleX(0.1);
		}
		29.5% {
			opacity: 1;
			transform: scaleX(1);
		}
		32.5%,
		100% {
			opacity: 0;
			transform: scaleX(1);
		}
	}

	@keyframes kf-scene3-a {
		0%,
		21% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
		25.5% {
			opacity: 0;
			transform: translateX(-44px) scale(0.96);
		}
		25.6%,
		95% {
			opacity: 0;
			transform: translateX(32px) scale(0.97);
		}
		100% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
	}

	@keyframes kf-scene3-b {
		0%,
		24% {
			opacity: 0;
			transform: translateX(44px) scale(0.96);
		}
		29%,
		53% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
		57.5%,
		100% {
			opacity: 0;
			transform: translateX(-44px) scale(0.96);
		}
	}

	@keyframes kf-scene3-c {
		0%,
		56% {
			opacity: 0;
			transform: translateX(44px) scale(0.96);
		}
		61%,
		91.5% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
		95.5%,
		100% {
			opacity: 0;
			transform: translateX(-32px) scale(0.97);
		}
	}

	@keyframes kf-url3-a {
		0%,
		22% {
			opacity: 1;
			transform: translateY(0);
		}
		26% {
			opacity: 0;
			transform: translateY(-8px);
		}
		26.1%,
		95.5% {
			opacity: 0;
			transform: translateY(8px);
		}
		100% {
			opacity: 1;
			transform: translateY(0);
		}
	}

	@keyframes kf-url3-b {
		0%,
		24% {
			opacity: 0;
			transform: translateY(8px);
		}
		28.5%,
		54% {
			opacity: 1;
			transform: translateY(0);
		}
		58%,
		100% {
			opacity: 0;
			transform: translateY(-8px);
		}
	}

	@keyframes kf-url3-c {
		0%,
		56% {
			opacity: 0;
			transform: translateY(8px);
		}
		60.5%,
		92% {
			opacity: 1;
			transform: translateY(0);
		}
		96%,
		100% {
			opacity: 0;
			transform: translateY(-8px);
		}
	}

	@keyframes kf-btn3-login {
		0%,
		10%,
		100% {
			border-color: var(--border);
			background: var(--surface);
			transform: scale(1);
		}
		17% {
			border-color: var(--accent);
			background: color-mix(in oklch, var(--accent) 10%, var(--surface));
			transform: scale(0.98);
		}
		24%,
		30% {
			border-color: color-mix(in oklch, var(--accent) 65%, var(--border));
			background: color-mix(in oklch, var(--accent) 8%, var(--surface));
			transform: scale(1);
		}
	}

	@keyframes kf-btn3-idp {
		0%,
		42%,
		100% {
			transform: scale(1);
			box-shadow: 0 0 0 0 transparent;
		}
		49% {
			transform: scale(0.965);
			box-shadow: 0 0 0 3px color-mix(in oklch, var(--accent) 42%, transparent);
		}
		56%,
		62% {
			transform: scale(1);
			box-shadow: 0 0 0 0 transparent;
		}
	}

	/* ---- Step 3 Keyframes (9.2s): Redesigned /device Split OTP -> Split Review -> In-Place Right Approval ---- */
	@keyframes kf-dev-entry {
		0%,
		26% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
		31% {
			opacity: 0;
			transform: translateX(-38px) scale(0.96);
		}
		31.1%,
		95% {
			opacity: 0;
			transform: translateX(28px) scale(0.97);
		}
		100% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
	}

	@keyframes kf-dev-review {
		0%,
		29.5% {
			opacity: 0;
			transform: translateX(38px) scale(0.96);
		}
		34.5%,
		91.5% {
			opacity: 1;
			transform: translateX(0) scale(1);
		}
		96%,
		100% {
			opacity: 0;
			transform: translateX(-28px) scale(0.97);
		}
	}

	@keyframes kf-dev-right-scopes {
		0%,
		60% {
			opacity: 1;
			transform: translateY(0);
		}
		64.5%,
		98% {
			opacity: 0;
			transform: translateY(-10px);
		}
		100% {
			opacity: 1;
			transform: translateY(0);
		}
	}

	@keyframes kf-dev-right-approved {
		0%,
		63% {
			opacity: 0;
			transform: translateY(12px);
		}
		67.5%,
		97% {
			opacity: 1;
			transform: translateY(0);
		}
		100% {
			opacity: 0;
			transform: translateY(12px);
		}
	}

	@keyframes kf-btn-primary {
		0%,
		48%,
		100% {
			transform: scale(1);
			box-shadow: 0 0 0 0 transparent;
		}
		54% {
			transform: scale(0.955);
			box-shadow: 0 0 0 3px color-mix(in oklch, var(--accent) 44%, transparent);
		}
		60%,
		66% {
			transform: scale(1);
			box-shadow: 0 0 0 0 transparent;
		}
	}

	@keyframes kf-otp-c0 {
		0%,
		3.5%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		6%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c1 {
		0%,
		6%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		8.5%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c2 {
		0%,
		8.5%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		11%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c3 {
		0%,
		11%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		13.5%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c4 {
		0%,
		13.5%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		16%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c5 {
		0%,
		16%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		18.5%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c6 {
		0%,
		18.5%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		21%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}
	@keyframes kf-otp-c7 {
		0%,
		21%,
		32%,
		100% {
			opacity: 0;
			transform: translateY(-5px);
		}
		23.5%,
		30% {
			opacity: 1;
			transform: translateY(0);
		}
	}

	/* ---- Step 2 & Step 4 Keyframes (5.4s) ---- */
	@keyframes kf-row-highlight {
		0%,
		12%,
		92%,
		100% {
			background: transparent;
		}
		20%,
		80% {
			background: color-mix(in oklch, var(--accent) 6%, transparent);
		}
	}

	@keyframes kf-token-type {
		0%,
		13% {
			max-width: 0ch;
			opacity: 0.4;
		}
		33%,
		86% {
			max-width: 18ch;
			opacity: 1;
		}
		94%,
		100% {
			max-width: 0ch;
			opacity: 0.4;
		}
	}

	@keyframes kf-cmd-click {
		0%,
		11%,
		22%,
		100% {
			transform: scale(1);
			box-shadow: 0 0 0 0 transparent;
		}
		15% {
			transform: scale(0.92);
			box-shadow: 0 0 0 3px color-mix(in oklch, var(--accent) 38%, transparent);
		}
	}

	/* ---- Virtual Cursor Keyframes ---- */
	/* Step 1: Click GitHub login (17%), then click IdP Approve (49%), then fade out for Console */
	@keyframes kf-vcursor-signin {
		0%,
		3% {
			left: 78%;
			top: 84%;
			opacity: 0;
		}
		7% {
			opacity: 1;
		}
		14%,
		23% {
			left: 54%;
			top: 52%;
			opacity: 1;
		}
		31% {
			left: 58%;
			top: 64%;
			opacity: 1;
		}
		45%,
		54% {
			left: 52%;
			top: 81%;
			opacity: 1;
		}
		64% {
			left: 74%;
			top: 68%;
			opacity: 0;
		}
		100% {
			left: 78%;
			top: 84%;
			opacity: 0;
		}
	}

	@keyframes kf-vpointer-signin {
		0%,
		14.5%,
		21%,
		46.5%,
		53%,
		100% {
			transform: scale(1);
		}
		17% {
			transform: scale(0.8);
		}
		49% {
			transform: scale(0.8);
		}
	}

	@keyframes kf-vripple-signin {
		0%,
		16% {
			opacity: 0;
			transform: scale(0.25);
		}
		17.5% {
			opacity: 0.9;
			transform: scale(0.55);
		}
		24% {
			opacity: 0;
			transform: scale(1.85);
		}
		24.1%,
		48% {
			opacity: 0;
			transform: scale(0.25);
		}
		49.5% {
			opacity: 0.9;
			transform: scale(0.55);
		}
		56% {
			opacity: 0;
			transform: scale(1.85);
		}
		56.1%,
		100% {
			opacity: 0;
			transform: scale(0.25);
		}
	}

	/* Step 2: Glide to LXNS row and click to focus & enter token (12.5%) */
	@keyframes kf-vcursor-bind {
		0%,
		2% {
			left: 76%;
			top: 158px;
			opacity: 0;
		}
		6% {
			opacity: 1;
		}
		10%,
		20% {
			left: 118px;
			top: 132px;
			opacity: 1;
		}
		32% {
			left: 68%;
			top: 152px;
			opacity: 0;
		}
		100% {
			left: 76%;
			top: 158px;
			opacity: 0;
		}
	}

	@keyframes kf-vpointer-bind {
		0%,
		10%,
		17%,
		100% {
			transform: scale(1);
		}
		12.5% {
			transform: scale(0.8);
		}
	}

	@keyframes kf-vripple-bind {
		0%,
		11.5% {
			opacity: 0;
			transform: scale(0.25);
		}
		13% {
			opacity: 0.9;
			transform: scale(0.55);
		}
		23% {
			opacity: 0;
			transform: scale(1.85);
		}
		23.1%,
		100% {
			opacity: 0;
			transform: scale(0.25);
		}
	}

	/* Step 3: After OTP auto-submits into split review, glide to "Approve device" and click (54%) */
	@media (width < 40rem) {
		.vcursor-authorize {
			/* The stacked review ends with two equal-width buttons. */
			--approve-x: 75%;
			--approve-y: calc(100% - 1.5rem);
		}
	}

	@keyframes kf-vcursor-authorize {
		0%,
		39% {
			left: 94%;
			top: 94%;
			opacity: 0;
		}
		43% {
			opacity: 1;
		}
		50%,
		58% {
			left: var(--approve-x, 85%);
			top: var(--approve-y, 76%);
			opacity: 1;
		}
		67% {
			left: 92%;
			top: 86%;
			opacity: 0;
		}
		100% {
			left: 94%;
			top: 94%;
			opacity: 0;
		}
	}

	@keyframes kf-vpointer-authorize {
		0%,
		51.5%,
		57.5%,
		100% {
			transform: scale(1);
		}
		54% {
			transform: scale(0.8);
		}
	}

	@keyframes kf-vripple-authorize {
		0%,
		53% {
			opacity: 0;
			transform: scale(0.25);
		}
		54.5% {
			opacity: 0.9;
			transform: scale(0.55);
		}
		62% {
			opacity: 0;
			transform: scale(1.85);
		}
		62.1%,
		100% {
			opacity: 0;
			transform: scale(0.25);
		}
	}

	/* Step 4: Glide to /b30 slash command pill and click (15%) to trigger PhiBot reply */
	@keyframes kf-vcursor-query {
		0%,
		3% {
			left: 62%;
			top: 72px;
			opacity: 0;
		}
		7% {
			opacity: 1;
		}
		12%,
		21% {
			left: 108px;
			top: 28px;
			opacity: 1;
		}
		33% {
			left: 56%;
			top: 56px;
			opacity: 0;
		}
		100% {
			left: 62%;
			top: 72px;
			opacity: 0;
		}
	}

	@keyframes kf-vpointer-query {
		0%,
		12%,
		19%,
		100% {
			transform: scale(1);
		}
		15% {
			transform: scale(0.8);
		}
	}

	@keyframes kf-vripple-query {
		0%,
		14% {
			opacity: 0;
			transform: scale(0.25);
		}
		15.5% {
			opacity: 0.9;
			transform: scale(0.55);
		}
		25% {
			opacity: 0;
			transform: scale(1.85);
		}
		25.1%,
		100% {
			opacity: 0;
			transform: scale(0.25);
		}
	}

	@keyframes kf-reveal-early {
		0%,
		18% {
			opacity: 0;
			transform: translateY(3px);
		}
		28%,
		84% {
			opacity: 1;
			transform: translateY(0);
		}
		94%,
		100% {
			opacity: 0;
			transform: translateY(3px);
		}
	}

	@keyframes kf-reveal-banner {
		0%,
		20% {
			opacity: 0;
			transform: translateY(6px);
		}
		30%,
		86% {
			opacity: 1;
			transform: translateY(0);
		}
		95%,
		100% {
			opacity: 0;
			transform: translateY(4px);
		}
	}
</style>
