<script lang="ts">
	import { Spring } from 'svelte/motion';
	import { t } from '#lib/i18n.ts';
	import {
		cycleTheme,
		getResolvedTheme,
		getThemeMode,
		type ThemeMode
	} from '#lib/theme.svelte.ts';

	interface Props {
		class?: string;
	}

	let { class: className = '' }: Props = $props();

	const resolved = $derived(getResolvedTheme());
	const mode = $derived(getThemeMode());
	const isDark = $derived(resolved === 'dark');
	const nextMode = $derived<ThemeMode>(
		mode === 'light' ? 'dark' : mode === 'dark' ? 'system' : 'light'
	);
	const nextLabel = $derived(
		nextMode === 'light'
			? t('site.theme.light')
			: nextMode === 'dark'
				? t('site.theme.dark')
				: t('site.theme.system')
	);

	// Exact Sun <-> Moon SVG path geometry with matching command topology for seamless morphing.
	const SUN_R = 4.25;
	const MOON_R = 8.5;
	const BITE_X = 17.5;
	const BITE_Y = 6.5;
	const BITE_R = Math.hypot(12 - BITE_X, 12 - MOON_R - BITE_Y);
	const BITE_FROM = (Math.atan2(12 - BITE_Y, 12 + MOON_R - BITE_X) * 180) / Math.PI;
	const BITE_TO = (Math.atan2(12 - MOON_R - BITE_Y, 12 - BITE_X) * 180) / Math.PI + 360;
	const RAYS = [0, -45, -90, -135, -180, -225, -270, -315] as const;

	const rad = (deg: number) => (deg * Math.PI) / 180;
	const lerp = (a: number, b: number, p: number) => a + (b - a) * p;
	const r2 = (v: number) => Math.round(v * 100) / 100;

	function arcCoords(
		cx: number,
		cy: number,
		r: number,
		a0: number,
		a1: number,
		pieces: number
	): number[] {
		const out: number[] = [];
		const step = (a1 - a0) / pieces;
		const k = (4 / 3) * Math.tan(rad(step) / 4);
		for (let i = 0; i < pieces; i++) {
			const t0 = rad(a0 + i * step);
			const t1 = rad(a0 + (i + 1) * step);
			out.push(
				cx + r * (Math.cos(t0) - k * Math.sin(t0)),
				cy + r * (Math.sin(t0) + k * Math.cos(t0)),
				cx + r * (Math.cos(t1) + k * Math.sin(t1)),
				cy + r * (Math.sin(t1) - k * Math.cos(t1)),
				cx + r * Math.cos(t1),
				cy + r * Math.sin(t1)
			);
		}
		return out;
	}

	function onMoonRim(deg: number): [number, number] {
		const ux = Math.cos(rad(deg));
		const uy = Math.sin(rad(deg));
		if (deg % 360 > -90 && deg % 360 < 0) {
			const fx = 12 - BITE_X;
			const fy = 12 - BITE_Y;
			const b = fx * ux + fy * uy;
			const c = fx * fx + fy * fy - BITE_R * BITE_R;
			const dist = -b - Math.sqrt(Math.max(0, b * b - c));
			return [12 + ux * Math.max(0, dist), 12 + uy * Math.max(0, dist)];
		}
		return [12 + ux * MOON_R, 12 + uy * MOON_R];
	}

	// Body path: M(x,y) + 4 cubic Beziers + Z (26 numeric coordinates each)
	const sunBody = [
		12,
		12 - SUN_R,
		...arcCoords(12, 12, SUN_R, -90, -360, 3),
		...arcCoords(12, 12, SUN_R, 0, -90, 1)
	];
	const moonBody = [
		12,
		12 - MOON_R,
		...arcCoords(12, 12, MOON_R, -90, -360, 3),
		...arcCoords(BITE_X, BITE_Y, BITE_R, BITE_FROM, BITE_TO, 1)
	];

	// Rays path: 8 x (M x1 y1 L x2 y2) (32 numeric coordinates each)
	const sunRays: number[] = [];
	const moonRays: number[] = [];
	for (const a of RAYS) {
		const c = Math.cos(rad(a));
		const s = Math.sin(rad(a));
		sunRays.push(12 + 6.85 * c, 12 + 6.85 * s, 12 + 9.25 * c, 12 + 9.25 * s);
		const [mx, my] = onMoonRim(a);
		moonRays.push(mx, my, mx, my);
	}

	function buildBodyPath(p: number): string {
		let d = `M${r2(lerp(sunBody[0], moonBody[0], p))} ${r2(lerp(sunBody[1], moonBody[1], p))}`;
		for (let i = 2; i < sunBody.length; i += 6) {
			d +=
				`C${r2(lerp(sunBody[i], moonBody[i], p))} ${r2(lerp(sunBody[i + 1], moonBody[i + 1], p))} ` +
				`${r2(lerp(sunBody[i + 2], moonBody[i + 2], p))} ${r2(lerp(sunBody[i + 3], moonBody[i + 3], p))} ` +
				`${r2(lerp(sunBody[i + 4], moonBody[i + 4], p))} ${r2(lerp(sunBody[i + 5], moonBody[i + 5], p))}`;
		}
		return `${d}Z`;
	}

	function buildRaysPath(p: number): string {
		let d = '';
		for (let i = 0; i < sunRays.length; i += 4) {
			d +=
				`M${r2(lerp(sunRays[i], moonRays[i], p))} ${r2(lerp(sunRays[i + 1], moonRays[i + 1], p))}` +
				`L${r2(lerp(sunRays[i + 2], moonRays[i + 2], p))} ${r2(lerp(sunRays[i + 3], moonRays[i + 3], p))}`;
		}
		return d;
	}

	const morph = new Spring(getResolvedTheme() === 'dark' ? 1 : 0, {
		stiffness: 0.12,
		damping: 0.56
	});

	let mounted = false;

	$effect(() => {
		const target = isDark ? 1 : 0;
		const reduce =
			typeof window !== 'undefined' &&
			window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		if (!mounted || reduce) {
			mounted = true;
			void morph.set(target, { instant: true });
		} else {
			morph.target = target;
		}
	});

	const bodyD = $derived(buildBodyPath(morph.current));
	const raysD = $derived(buildRaysPath(morph.current));

	function handleClick(event: MouseEvent): void {
		cycleTheme(event.currentTarget as HTMLElement);
	}
</script>

<button
	class="relative inline-flex size-10 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-border bg-surface text-fg-2 transition-colors duration-150 hover:border-border-strong hover:bg-hover hover:text-fg focus-visible:ring-2 focus-visible:ring-link focus-visible:outline-none sm:size-8 {className}"
	type="button"
	aria-label={t('site.theme.toggle')}
	title={nextLabel}
	onclick={handleClick}
>
	{#if mode === 'system'}
		<span class="absolute right-1 bottom-1 size-1.5 rounded-full bg-link" aria-hidden="true"></span>
	{/if}
	<svg
		viewBox="0 0 24 24"
		width="16"
		height="16"
		fill="none"
		stroke="currentColor"
		stroke-width="1.75"
		stroke-linecap="round"
		stroke-linejoin="round"
		class="shrink-0"
		aria-hidden="true"
		focusable="false"
	>
		<path d={bodyD} />
		<path d={raysD} />
	</svg>
</button>
