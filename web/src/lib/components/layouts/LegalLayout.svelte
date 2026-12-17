<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/state';
	import { List } from 'lucide-svelte';
	import type { LegalHeading } from '#lib/legal.ts';
	import SiteLayout from './SiteLayout.svelte';
	import { t } from '#lib/i18n.ts';

	let {
		children,
		headings = []
	}: { children: Snippet; headings?: LegalHeading[] } = $props();

	const path = $derived(page.url.pathname);
	let article = $state<HTMLElement>();
	let activeIndex = $state(0);

	$effect(() => {
		if (!article) return;
		void path;

		const elements = Array.from(article.querySelectorAll<HTMLElement>('h2, h3'));
		elements.forEach((element, index) => {
			if (!element.id) element.id = `legal-heading-${index}`;
		});

		const updateActive = () => {
			if (elements.length === 0) {
				activeIndex = 0;
				return;
			}

			let next = 0;
			for (let index = 0; index < elements.length; index += 1) {
				if (elements[index].getBoundingClientRect().top <= 144) {
					next = index;
				} else {
					break;
				}
			}

			if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2) {
				next = elements.length - 1;
			}

			activeIndex = next;
		};

		updateActive();
		window.addEventListener('scroll', updateActive, { passive: true });
		window.addEventListener('resize', updateActive);

		return () => {
			window.removeEventListener('scroll', updateActive);
			window.removeEventListener('resize', updateActive);
		};
	});
</script>

{#snippet tocLinks()}
	<ul class="space-y-1 text-[13px]">
		{#each headings as heading, index}
			<li>
				<a
					href={`#legal-heading-${index}`}
					aria-current={activeIndex === index ? 'location' : undefined}
					class="relative flex rounded-md py-1 pr-2 leading-snug transition-colors {heading.level === 3
						? 'pl-5'
						: 'pl-3'} {activeIndex === index
						? 'bg-surface-2 font-medium text-fg'
						: heading.level === 3
							? 'text-fg-3 hover:bg-surface-2 hover:text-fg'
							: 'text-fg-2 hover:bg-surface-2 hover:text-fg'}"
				>
					<span
						class="absolute inset-y-1 left-0 w-0.5 rounded-full bg-link transition-opacity {activeIndex ===
						index
							? 'opacity-100'
							: 'opacity-0'}"
						aria-hidden="true"
					></span>
					<span>{heading.text}</span>
				</a>
			</li>
		{/each}
	</ul>
{/snippet}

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
				<details class="mt-6 rounded-xl border border-border bg-surface px-4 py-3 lg:hidden">
					<summary class="cursor-pointer text-sm font-medium text-fg-2">
						{t('legal.toc')}
					</summary>
					<div class="mt-2">
						{@render tocLinks()}
					</div>
				</details>
			{/if}

			<article bind:this={article} class="prose legal-prose mt-8">
				{@render children()}
			</article>
		</div>

		{#if headings.length}
			<aside class="hidden lg:block" aria-label={t('legal.toc')}>
				<div class="sticky top-24 max-h-[calc(100vh-8rem)] overflow-y-auto pr-1">
					<p class="mb-2 flex items-center gap-1.5 text-xs font-medium text-fg-3">
						<List size={13} aria-hidden="true" />
						<span>{t('legal.toc')}</span>
					</p>
					{@render tocLinks()}
				</div>
			</aside>
		{/if}
	</div>
</SiteLayout>
