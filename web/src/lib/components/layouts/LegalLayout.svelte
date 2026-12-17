<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import { ChevronDown } from 'lucide-svelte';
	import SteppedToc from '#lib/components/ui/SteppedToc.svelte';
	import type { LegalHeading } from '#lib/legal.ts';
	import SiteLayout from './SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';

	let {
		children,
		headings = []
	}: { children: Snippet; headings?: LegalHeading[] } = $props();

	const path = $derived(page.url.pathname);
	let article = $state<HTMLElement>();
	let tocScrollEl = $state<HTMLElement>();
	let mobileDetails = $state<HTMLDetailsElement>();
	let activeStart = $state(0);
	let activeEnd = $state(0);

	$effect(() => {
		if (!article) return;
		void path;

		const elements = Array.from(article.querySelectorAll<HTMLElement>('h2, h3'));
		elements.forEach((element, index) => {
			if (!element.id) element.id = `legal-heading-${index}`;
		});

		const updateActive = () => {
			if (elements.length === 0) {
				activeStart = 0;
				activeEnd = 0;
				return;
			}

			const viewTop = 104;
			const viewBottom = Math.max(viewTop + 120, window.innerHeight * 0.82);
			const articleBottom = article ? article.getBoundingClientRect().bottom : viewBottom;
			const atBottom =
				window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;

			let start = -1;
			let end = -1;

			for (let i = 0; i < elements.length; i += 1) {
				const top = elements[i].getBoundingClientRect().top;
				const nextTop =
					i + 1 < elements.length ? elements[i + 1].getBoundingClientRect().top : articleBottom;
				// A section is active while its range overlaps the viewport reading band.
				if (nextTop > viewTop && top < viewBottom) {
					if (start === -1) start = i;
					end = i;
				}
			}

			if (start === -1) {
				let fallback = 0;
				for (let i = 0; i < elements.length; i += 1) {
					if (elements[i].getBoundingClientRect().top <= viewTop + 40) {
						fallback = i;
					} else {
						break;
					}
				}
				start = fallback;
				end = fallback;
			}

			if (atBottom) {
				end = elements.length - 1;
				if (start > end) start = end;
			}

			activeStart = start;
			activeEnd = end;
		};

		updateActive();
		window.addEventListener('scroll', updateActive, { passive: true });
		window.addEventListener('resize', updateActive);

		return () => {
			window.removeEventListener('scroll', updateActive);
			window.removeEventListener('resize', updateActive);
		};
	});

	// Keep active TOC items comfortably scrolled inside the sticky sidebar on long documents.
	$effect(() => {
		const container = tocScrollEl;
		const start = activeStart;
		const end = activeEnd;
		if (!container) return;

		const firstEl = container.querySelector<HTMLElement>(`a[data-toc-index="${start}"]`);
		const lastEl = container.querySelector<HTMLElement>(`a[data-toc-index="${end}"]`);
		if (!firstEl || !lastEl) return;

		const containerRect = container.getBoundingClientRect();
		const firstRect = firstEl.getBoundingClientRect();
		const lastRect = lastEl.getBoundingClientRect();
		const pad = 40;

		if (firstRect.top < containerRect.top + pad) {
			container.scrollTop += firstRect.top - (containerRect.top + pad);
		} else if (lastRect.bottom > containerRect.bottom - pad) {
			container.scrollTop += lastRect.bottom - (containerRect.bottom - pad);
		}
	});
</script>

<SiteLayout width="default">
	<div class="mx-auto grid max-w-6xl gap-8 lg:grid-cols-[minmax(0,800px)_280px] lg:justify-center lg:gap-16">
		<div class="min-w-0">
			<nav
				class="inline-flex items-center gap-1 rounded-xl border border-border bg-surface p-1"
				aria-label={t('legal.navigation')}
			>
				<a
					href="/legal/terms"
					aria-current={path === '/legal/terms' ? 'page' : undefined}
					class="rounded-lg px-3 py-1.5 text-sm transition-colors {path === '/legal/terms'
						? 'bg-fg font-medium text-bg shadow-sm'
						: 'text-fg-2 hover:bg-surface-2 hover:text-fg'}"
				>
					{t('legal.terms')}
				</a>
				<a
					href="/legal/privacy"
					aria-current={path === '/legal/privacy' ? 'page' : undefined}
					class="rounded-lg px-3 py-1.5 text-sm transition-colors {path === '/legal/privacy'
						? 'bg-fg font-medium text-bg shadow-sm'
						: 'text-fg-2 hover:bg-surface-2 hover:text-fg'}"
				>
					{t('legal.privacy')}
				</a>
			</nav>

			{#if headings.length}
				<details
					bind:this={mobileDetails}
					class="group mt-6 rounded-xl border border-border bg-surface lg:hidden"
				>
					<summary
						class="flex cursor-pointer items-center gap-2 px-4 py-3 text-sm font-medium text-fg-2 [&::-webkit-details-marker]:hidden"
					>
						<svg
							width="14"
							height="14"
							viewBox="0 0 16 16"
							fill="none"
							stroke="currentColor"
							stroke-width="1.5"
							stroke-linecap="round"
							aria-hidden="true"
						>
							<path d="M2.5 4h11M2.5 8h7.5M2.5 12h9.5" />
						</svg>
						<span>{t('legal.toc')}</span>
						<ChevronDown
							size={16}
							class="ml-auto transition-transform group-open:rotate-180"
							aria-hidden="true"
						/>
					</summary>
					<div
						class="mx-4 mb-3 max-h-[min(55dvh,32rem)] mask-b-from-[calc(100%-1rem)] overflow-y-auto overscroll-contain"
					>
						<SteppedToc
							{headings}
							{activeStart}
							{activeEnd}
							onSelect={() => {
								if (mobileDetails) mobileDetails.open = false;
							}}
						/>
					</div>
				</details>
			{/if}

			<article bind:this={article} class="prose legal-prose mt-8">
				{@render children()}
			</article>
		</div>

		{#if headings.length}
			<aside class="hidden lg:block" aria-label={t('legal.toc')}>
				<div class="sticky top-24 flex max-h-[calc(100vh-8rem)] flex-col">
					<p class="mb-3 flex shrink-0 items-center gap-2 text-[13px] font-medium text-fg-2">
						<svg
							width="14"
							height="14"
							viewBox="0 0 16 16"
							fill="none"
							stroke="currentColor"
							stroke-width="1.5"
							stroke-linecap="round"
							class="text-fg-3"
							aria-hidden="true"
						>
							<path d="M2.5 4h11M2.5 8h7.5M2.5 12h9.5" />
						</svg>
						<span>{t('legal.toc')}</span>
					</p>
					<div bind:this={tocScrollEl} class="toc-scroll min-h-0 overflow-y-auto pr-2 pb-4">
						<SteppedToc {headings} {activeStart} {activeEnd} />
					</div>
				</div>
			</aside>
		{/if}
	</div>
</SiteLayout>

<style>
	.toc-scroll {
		scrollbar-width: none;
		-ms-overflow-style: none;
	}
	.toc-scroll::-webkit-scrollbar {
		display: none;
	}
</style>
