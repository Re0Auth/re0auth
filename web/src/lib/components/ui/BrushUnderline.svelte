<script lang="ts">
	let {
		active = true,
		delay = 540,
		class: className = ''
	}: {
		active?: boolean;
		delay?: number;
		class?: string;
	} = $props();

	// Dense chalk/pastel particle spray at the left head, coalescing into the twin strokes
	const headParticles: ReadonlyArray<{
		cx: number;
		cy: number;
		rx: number;
		ry: number;
		rot?: number;
		fill: string;
		o: number;
	}> = [
		// Leading airy scatter (far-left tip)
		{ cx: 2.2, cy: 28.4, rx: 1.5, ry: 1.3, fill: '#d8b4fe', o: 0.55 },
		{ cx: 4.8, cy: 23.8, rx: 2.1, ry: 1.7, rot: -15, fill: '#c084fc', o: 0.78 },
		{ cx: 6.4, cy: 33.2, rx: 1.8, ry: 1.4, rot: -10, fill: '#c084fc', o: 0.65 },
		{ cx: 8.5, cy: 27.6, rx: 2.6, ry: 2.0, rot: -18, fill: '#b565f8', o: 0.88 },
		{ cx: 9.8, cy: 19.2, rx: 1.4, ry: 1.2, fill: '#d8b4fe', o: 0.66 },
		{ cx: 11.4, cy: 38.4, rx: 1.9, ry: 1.5, rot: -12, fill: '#c084fc', o: 0.72 },
		{ cx: 13.6, cy: 24.4, rx: 2.8, ry: 2.1, rot: -14, fill: '#a855f7', o: 0.92 },
		{ cx: 14.8, cy: 30.2, rx: 2.2, ry: 1.7, rot: -16, fill: '#b565f8', o: 0.84 },
		{ cx: 16.5, cy: 36.4, rx: 2.5, ry: 1.8, rot: -15, fill: '#a855f7', o: 0.85 },
		{ cx: 17.8, cy: 18.6, rx: 1.7, ry: 1.3, rot: -12, fill: '#c084fc', o: 0.72 },
		{ cx: 19.6, cy: 26.8, rx: 3.0, ry: 2.2, rot: -14, fill: '#a855f7', o: 0.94 },
		{ cx: 20.8, cy: 21.8, rx: 2.3, ry: 1.8, rot: -18, fill: '#b565f8', o: 0.88 },
		{ cx: 22.4, cy: 35.0, rx: 2.7, ry: 1.9, rot: -14, fill: '#b565f8', o: 0.9 },
		{ cx: 24.2, cy: 40.2, rx: 1.5, ry: 1.2, fill: '#c084fc', o: 0.62 },
		// Coalescing granular bridge
		{ cx: 25.8, cy: 16.4, rx: 1.6, ry: 1.3, fill: '#d8b4fe', o: 0.68 },
		{ cx: 26.6, cy: 23.6, rx: 3.1, ry: 2.2, rot: -14, fill: '#a855f7', o: 0.96 },
		{ cx: 28.4, cy: 32.8, rx: 2.8, ry: 2.0, rot: -15, fill: '#a855f7', o: 0.92 },
		{ cx: 30.5, cy: 27.2, rx: 2.2, ry: 1.6, rot: -12, fill: '#c084fc', o: 0.8 },
		{ cx: 32.2, cy: 19.8, rx: 2.6, ry: 1.9, rot: -12, fill: '#b565f8', o: 0.92 },
		{ cx: 34.4, cy: 36.2, rx: 1.7, ry: 1.3, fill: '#c084fc', o: 0.66 },
		{ cx: 36.0, cy: 14.4, rx: 1.8, ry: 1.4, rot: -10, fill: '#c084fc', o: 0.72 },
		{ cx: 38.2, cy: 29.8, rx: 2.5, ry: 1.8, rot: -13, fill: '#b565f8', o: 0.86 },
		{ cx: 41.5, cy: 17.6, rx: 2.3, ry: 1.7, rot: -10, fill: '#a855f7', o: 0.9 },
		{ cx: 44.2, cy: 32.4, rx: 1.5, ry: 1.2, fill: '#c084fc', o: 0.58 },
		{ cx: 46.8, cy: 12.6, rx: 1.5, ry: 1.2, fill: '#d8b4fe', o: 0.62 },
		{ cx: 49.5, cy: 25.8, rx: 2.0, ry: 1.5, rot: -10, fill: '#c084fc', o: 0.72 },
		{ cx: 54.0, cy: 14.2, rx: 1.6, ry: 1.2, fill: '#c084fc', o: 0.62 },
		{ cx: 58.6, cy: 28.0, rx: 1.4, ry: 1.1, fill: '#c084fc', o: 0.52 },
		{ cx: 63.4, cy: 12.0, rx: 1.3, ry: 1.0, fill: '#d8b4fe', o: 0.5 },
		{ cx: 69.2, cy: 23.4, rx: 1.2, ry: 0.95, fill: '#c084fc', o: 0.44 },
		{ cx: 76.5, cy: 11.4, rx: 1.1, ry: 0.9, fill: '#c084fc', o: 0.38 }
	];

	// Chalk porosity cutouts carved out of the stroke head so it visibly breaks into grains
	const headCutouts: ReadonlyArray<{ cx: number; cy: number; rx: number; ry: number; rot?: number; o: number }> = [
		{ cx: 18, cy: 25.2, rx: 2.8, ry: 2.0, rot: -14, o: 0.95 },
		{ cx: 23, cy: 34.4, rx: 2.6, ry: 1.8, rot: -14, o: 0.92 },
		{ cx: 26, cy: 22.8, rx: 2.5, ry: 1.9, rot: -12, o: 0.9 },
		{ cx: 31, cy: 31.8, rx: 2.6, ry: 1.7, rot: -13, o: 0.86 },
		{ cx: 34, cy: 21.0, rx: 2.3, ry: 1.7, rot: -12, o: 0.85 },
		{ cx: 39, cy: 25.6, rx: 2.7, ry: 1.6, rot: -12, o: 0.82 },
		{ cx: 43, cy: 30.2, rx: 2.2, ry: 1.5, rot: -12, o: 0.78 },
		{ cx: 46, cy: 19.0, rx: 2.4, ry: 1.6, rot: -10, o: 0.78 },
		{ cx: 51, cy: 23.6, rx: 2.3, ry: 1.4, rot: -10, o: 0.72 },
		{ cx: 56, cy: 18.2, rx: 2.0, ry: 1.4, rot: -9, o: 0.65 },
		{ cx: 61, cy: 22.2, rx: 2.1, ry: 1.3, rot: -8, o: 0.58 },
		{ cx: 66, cy: 16.8, rx: 1.8, ry: 1.2, rot: -8, o: 0.5 },
		{ cx: 73, cy: 19.6, rx: 1.7, ry: 1.1, rot: -7, o: 0.42 },
		{ cx: 81, cy: 16.4, rx: 1.5, ry: 1.0, rot: -6, o: 0.34 },
		{ cx: 29, cy: 27.6, rx: 4.5, ry: 1.3, rot: -14, o: 0.85 },
		{ cx: 48, cy: 26.8, rx: 4.2, ry: 1.2, rot: -11, o: 0.7 },
		{ cx: 64, cy: 19.4, rx: 3.6, ry: 1.0, rot: -9, o: 0.5 }
	];
</script>

<svg
	class="brush-underline pointer-events-none block overflow-visible {className}"
	class:is-active={active}
	viewBox="0 0 240 46"
	preserveAspectRatio="none"
	aria-hidden="true"
	style="--bu-delay: {delay}ms;"
>
	<defs>
		<!-- Dissolves the far-left tip so the stroke emerges organically out of chalk particles -->
		<linearGradient id="re0-head-dissolve" x1="0%" y1="0%" x2="100%" y2="0%">
			<stop offset="0%" stop-color="black" />
			<stop offset="6%" stop-color="#333333" />
			<stop offset="16%" stop-color="#999999" />
			<stop offset="30%" stop-color="white" />
			<stop offset="100%" stop-color="white" />
		</linearGradient>

		<linearGradient id="re0-brush-main" x1="0%" y1="65%" x2="100%" y2="25%">
			<stop offset="0%" stop-color="#c084fc" stop-opacity="0.82" />
			<stop offset="22%" stop-color="#b566fb" stop-opacity="0.95" />
			<stop offset="40%" stop-color="#a855f7" stop-opacity="0.99" />
			<stop offset="100%" stop-color="#b164fb" stop-opacity="1" />
		</linearGradient>

		<linearGradient id="re0-brush-split" x1="0%" y1="75%" x2="100%" y2="25%">
			<stop offset="0%" stop-color="#c084fc" stop-opacity="0.78" />
			<stop offset="32%" stop-color="#b566fb" stop-opacity="0.92" />
			<stop offset="72%" stop-color="#a855f7" stop-opacity="0.9" />
			<stop offset="100%" stop-color="#b164fb" stop-opacity="0.45" />
		</linearGradient>

		<!-- Head-only dissolve + granular chalk porosity cutouts -->
		<mask id="re0-head-grain-mask">
			<rect x="0" y="0" width="240" height="46" fill="url(#re0-head-dissolve)" />
			{#each headCutouts as hole, idx (idx)}
				<ellipse
					cx={hole.cx}
					cy={hole.cy}
					rx={hole.rx}
					ry={hole.ry}
					transform={hole.rot ? `rotate(${hole.rot} ${hole.cx} ${hole.cy})` : undefined}
					fill="black"
					fill-opacity={hole.o}
				/>
			{/each}
		</mask>
	</defs>

	<g mask="url(#re0-head-grain-mask)">
		<!-- Bold main purple chalk sweep -->
		<path
			class="brush-stroke brush-stroke-1"
			fill="url(#re0-brush-main)"
			d="M 10 24.4 C 48 13.8, 126 9.4, 228 6.4 C 236.5 6.2, 237.5 16.2, 229.2 17.0 C 134 20.0, 60 24.2, 15 32.0 C 8.5 33.1, 6.2 25.6, 10 24.4 Z"
		/>

		<!-- Thick lower split sweep at the head merging into the main body -->
		<path
			class="brush-stroke brush-stroke-2"
			fill="url(#re0-brush-split)"
			d="M 16 35.0 C 54 24.0, 114 17.4, 190 12.6 C 194.8 12.3, 195.6 17.4, 190.4 18.2 C 120 22.8, 64 29.2, 24 39.8 C 17.5 41.5, 12.8 36.2, 16 35.0 Z"
		/>
	</g>

	<!-- Rich chalk particle spray at the left head coalescing into the stroke -->
	<g class="brush-stroke brush-stroke-3">
		{#each headParticles as p, idx (idx)}
			<ellipse
				cx={p.cx}
				cy={p.cy}
				rx={p.rx}
				ry={p.ry}
				transform={p.rot ? `rotate(${p.rot} ${p.cx} ${p.cy})` : undefined}
				fill={p.fill}
				fill-opacity={p.o}
			/>
		{/each}
	</g>
</svg>

<style>
	.brush-stroke {
		will-change: clip-path, opacity;
	}

	@media (prefers-reduced-motion: no-preference) {
		.brush-stroke {
			clip-path: inset(0 100% 0 0);
			opacity: 0.2;
		}

		.brush-underline.is-active .brush-stroke-1 {
			animation: brush-draw 640ms cubic-bezier(0.22, 1, 0.36, 1) var(--bu-delay, 540ms) forwards;
		}

		.brush-underline.is-active .brush-stroke-2 {
			animation: brush-draw 600ms cubic-bezier(0.22, 1, 0.36, 1)
				calc(var(--bu-delay, 540ms) + 85ms) forwards;
		}

		.brush-underline.is-active .brush-stroke-3 {
			animation: brush-draw 460ms cubic-bezier(0.22, 1, 0.36, 1) var(--bu-delay, 540ms) forwards;
		}
	}

	@keyframes brush-draw {
		0% {
			clip-path: inset(0 100% 0 0);
			opacity: 0.3;
		}
		20% {
			opacity: 1;
		}
		100% {
			clip-path: inset(0 0% 0 0);
			opacity: 1;
		}
	}
</style>
