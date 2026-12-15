<script lang="ts">
	import type { LegalHeading } from '#lib/legal.ts';

	interface Props {
		headings: LegalHeading[];
		activeStart: number;
		activeEnd: number;
		onSelect?: () => void;
	}

	let { headings, activeStart, activeEnd, onSelect }: Props = $props();

	interface ItemRect {
		top: number;
		bottom: number;
	}

	const X_L2 = 5;
	const X_L3 = 15;
	const BEVEL = 5;

	let listEl = $state<HTMLUListElement>();
	let rects = $state<ItemRect[]>([]);
	let railHeight = $state(0);

	function xOf(level: 2 | 3): number {
		return level === 3 ? X_L3 : X_L2;
	}

	function measure(): void {
		if (!listEl) return;
		const links = Array.from(listEl.querySelectorAll<HTMLAnchorElement>('a[data-toc-item]'));
		if (links.length === 0) {
			rects = [];
			railHeight = 0;
			return;
		}
		rects = links.map((el) => ({
			top: el.offsetTop,
			bottom: el.offsetTop + el.offsetHeight
		}));
		railHeight = listEl.scrollHeight;
	}

	$effect(() => {
		void headings;
		if (!listEl) return;

		measure();
		const observer = new ResizeObserver(measure);
		observer.observe(listEl);
		for (const child of listEl.children) {
			observer.observe(child);
		}
		if (typeof document !== 'undefined' && document.fonts?.ready) {
			void document.fonts.ready.then(measure);
		}

		return () => observer.disconnect();
	});

	const railPath = $derived.by(() => {
		if (rects.length === 0 || rects.length !== headings.length) return '';
		const parts: string[] = [];
		const firstX = xOf(headings[0].level);
		parts.push(`M ${firstX} ${rects[0].top + 5}`);

		for (let i = 1; i < rects.length; i += 1) {
			const prevX = xOf(headings[i - 1].level);
			const currX = xOf(headings[i].level);
			if (prevX !== currX) {
				const midY = rects[i].top;
				const y1 = Math.max(rects[i - 1].top + 5, midY - BEVEL);
				const y2 = Math.min(rects[i].bottom - 5, midY + BEVEL);
				parts.push(`L ${prevX} ${y1}`);
				parts.push(`L ${currX} ${y2}`);
			}
		}

		const lastIdx = rects.length - 1;
		const lastX = xOf(headings[lastIdx].level);
		parts.push(`L ${lastX} ${Math.max(rects[lastIdx].top + 5, rects[lastIdx].bottom - 5)}`);
		return parts.join(' ');
	});

	const activeMetrics = $derived.by(() => {
		if (rects.length === 0 || rects.length !== headings.length) {
			return { ready: false, top: 0, bottom: 0, dotX: X_L2 };
		}
		const s = Math.min(Math.max(activeStart, 0), rects.length - 1);
		const e = Math.min(Math.max(activeEnd, s), rects.length - 1);
		return {
			ready: true,
			top: rects[s].top + 5,
			bottom: Math.max(rects[s].top + 10, rects[e].bottom - 5),
			dotX: xOf(headings[s].level)
		};
	});
</script>

<div class="relative">
	{#if railPath && railHeight > 0}
		<!-- Base stepped rail -->
		<svg
			class="pointer-events-none absolute top-0 left-0"
			width="20"
			height={railHeight}
			viewBox="0 0 20 {railHeight}"
			fill="none"
			aria-hidden="true"
		>
			<path
				d={railPath}
				stroke="var(--border)"
				stroke-width="1.25"
				stroke-linecap="round"
				stroke-linejoin="round"
			/>
		</svg>

		<!-- Active accent segment masked along the exact stepped rail -->
		{#if activeMetrics.ready}
			<div
				class="toc-active-rail pointer-events-none absolute top-0 left-0 w-5"
				style="height: {railHeight}px; clip-path: inset({activeMetrics.top}px 0px {Math.max(
					0,
					railHeight - activeMetrics.bottom
				)}px 0px);"
				aria-hidden="true"
			>
				<svg width="20" height={railHeight} viewBox="0 0 20 {railHeight}" fill="none">
					<path
						d={railPath}
						stroke="var(--accent)"
						stroke-width="1.75"
						stroke-linecap="round"
						stroke-linejoin="round"
					/>
				</svg>
			</div>

			<span
				class="toc-active-dot pointer-events-none absolute h-[5px] w-[5px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-link"
				style="left: {activeMetrics.dotX}px; top: {activeMetrics.top}px;"
				aria-hidden="true"
			></span>
		{/if}
	{/if}

	<ul bind:this={listEl} class="relative text-sm lg:text-[13px]">
		{#each headings as heading, index (index)}
			{@const isActive = index >= activeStart && index <= activeEnd}
			<li>
				<a
					data-toc-item
					data-toc-index={index}
					href={`#legal-heading-${index}`}
					aria-current={index === activeStart ? 'location' : undefined}
					onclick={() => onSelect?.()}
					class="block py-3 leading-5 transition-colors duration-150 lg:py-1.5 lg:pr-2 lg:leading-[1.45] {heading.level === 3
						? 'pl-[30px]'
						: 'pl-5'} {isActive
						? 'text-link'
						: heading.level === 3
							? 'text-fg-3 hover:text-fg'
							: 'text-fg-2 hover:text-fg'}"
				>
					{heading.text}
				</a>
			</li>
		{/each}
	</ul>
</div>

<style>
	.toc-active-rail {
		transition: clip-path 220ms cubic-bezier(0.22, 1, 0.36, 1);
	}

	.toc-active-dot {
		transition:
			top 220ms cubic-bezier(0.22, 1, 0.36, 1),
			left 220ms cubic-bezier(0.22, 1, 0.36, 1);
	}
</style>
