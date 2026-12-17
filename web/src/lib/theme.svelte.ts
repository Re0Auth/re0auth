import { flushSync } from 'svelte';

export type ThemeMode = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

type Origin = HTMLElement | { x: number; y: number } | null;

interface TransitionPoint {
	x: number;
	y: number;
	reach: number;
	box: DOMRect | null;
	radius: number;
}

interface ActiveTransition {
	transition: ViewTransition;
	target: ResolvedTheme;
	mode: ThemeMode;
	named: HTMLElement | null;
	prevName: string;
	animations: Animation[];
	onRootClick: (event: MouseEvent) => void;
}

const TRANSITION_DURATION_MS = 680;
const REDUCED_DURATION_MS = 160;
// Non-linear exponential ease-out: crisp immediate burst from the button, silky long deceleration.
const CIRCLE_EASING = 'cubic-bezier(0.16, 1, 0.3, 1)';
const FADE_EASING = 'cubic-bezier(0.22, 1, 0.36, 1)';
const BUTTON_LAYER = 'theme-toggle-button';
const THEME_CYCLE: ThemeMode[] = ['light', 'dark', 'system'];

function initialDomMode(): ThemeMode {
	if (typeof document === 'undefined') return 'system';
	const v = document.documentElement.dataset.themeMode;
	return v === 'light' || v === 'dark' || v === 'system' ? v : 'system';
}

function initialDomResolved(): ResolvedTheme {
	if (typeof document === 'undefined') return 'light';
	return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

let mode = $state<ThemeMode>(initialDomMode());
let resolved = $state<ResolvedTheme>(initialDomResolved());
let initialized = false;
let activeRun: ActiveTransition | null = null;
let generation = 0;

function resolveSystem(): ResolvedTheme {
	if (typeof window === 'undefined') return 'light';
	return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function readDomTheme(): ResolvedTheme {
	if (typeof document === 'undefined') return resolved;
	return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

export function getThemeMode(): ThemeMode {
	return mode;
}

export function getResolvedTheme(): ResolvedTheme {
	return resolved;
}

export function applyTheme(next: ThemeMode, persist = false): void {
	const nextResolved: ResolvedTheme = next === 'system' ? resolveSystem() : next;
	mode = next;
	resolved = nextResolved;
	if (typeof document === 'undefined') return;
	const root = document.documentElement;
	root.dataset.themeMode = next;
	root.dataset.theme = nextResolved;
	if (persist && typeof localStorage !== 'undefined') {
		try {
			localStorage.setItem('theme', next);
		} catch {
			// Ignore storage errors (private mode / quota).
		}
	}
}

export function initTheme(): void {
	if (typeof document === 'undefined') return;
	const root = document.documentElement;
	const currentMode = root.dataset.themeMode as ThemeMode | undefined;
	if (currentMode === 'light' || currentMode === 'dark' || currentMode === 'system') {
		mode = currentMode;
		resolved = readDomTheme();
	} else {
		let stored: ThemeMode | null = null;
		try {
			stored = localStorage.getItem('theme') as ThemeMode | null;
		} catch {
			stored = null;
		}
		if (stored === 'light' || stored === 'dark' || stored === 'system') {
			applyTheme(stored);
		} else {
			applyTheme('system');
		}
	}

	if (!initialized && typeof window !== 'undefined') {
		initialized = true;
		const query = window.matchMedia('(prefers-color-scheme: dark)');
		query.addEventListener('change', () => {
			if (mode === 'system') {
				applyTheme('system');
			}
		});
	}
}

function locateOrigin(from: Origin | undefined): TransitionPoint {
	const w = window.innerWidth;
	const h = window.innerHeight;
	const box = from && 'getBoundingClientRect' in from ? from.getBoundingClientRect() : null;
	const x = box ? box.left + box.width / 2 : from && 'x' in from ? from.x : w / 2;
	const y = box ? box.top + box.height / 2 : from && 'y' in from ? from.y : h / 2;
	const radius = box
		? Number.parseFloat(getComputedStyle(from as Element).borderTopLeftRadius) || 0
		: 0;
	const reach = Math.hypot(Math.max(x, w - x), Math.max(y, h - y));
	return { x, y, reach, box, radius };
}

function releaseRun(run: ActiveTransition): void {
	const root = document.documentElement;
	root.removeEventListener('click', run.onRootClick);
	root.removeAttribute('data-theme-transition');
	root.style.removeProperty('--theme-toggle-radius');
	for (const anim of run.animations) {
		anim.cancel();
	}
	if (run.named) {
		if (run.prevName) {
			run.named.style.setProperty('view-transition-name', run.prevName);
		} else {
			run.named.style.removeProperty('view-transition-name');
		}
	}
}

function commitWithFrozenTransitions(next: ThemeMode): void {
	const root = document.documentElement;
	root.setAttribute('data-theme-transition-still', '');
	flushSync(() => {
		applyTheme(next, true);
	});
	// Force layout flush so old & new View Transition snapshots stay crisp with zero CSS color bleed.
	void getComputedStyle(root).opacity;
	root.removeAttribute('data-theme-transition-still');
}

export function switchTheme(next: ThemeMode, from?: Origin): void {
	const nextResolved = next === 'system' ? resolveSystem() : next;
	const turn = ++generation;
	const commit = () => {
		if (turn === generation) {
			commitWithFrozenTransitions(next);
		}
	};

	if (activeRun) {
		const previous = activeRun;
		activeRun = null;
		previous.transition.skipTransition();
		releaseRun(previous);
	}

	if (
		typeof document === 'undefined' ||
		typeof document.startViewTransition !== 'function' ||
		nextResolved === readDomTheme()
	) {
		applyTheme(next, true);
		return;
	}

	const root = document.documentElement;
	const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
	const at = locateOrigin(from);

	// Freeze the current theme in ::view-transition-old(root) and expand the new theme
	// outward from the toggle button through a crisp circular clip-path mask.
	root.setAttribute('data-theme-transition', '');
	root.style.setProperty('--theme-toggle-radius', `${at.radius}px`);

	const named = at.box && from && 'style' in from ? (from as HTMLElement) : null;
	const prevName = named?.style.getPropertyValue('view-transition-name') ?? '';
	named?.style.setProperty('view-transition-name', BUTTON_LAYER);

	// Allow rapid consecutive clicks on the toggle button even while the circular mask is expanding.
	const onRootClick = (event: MouseEvent) => {
		const box = at.box;
		if (event.target !== root || !box) return;
		const { clientX: cx, clientY: cy } = event;
		if (cx >= box.left && cx <= box.right && cy >= box.top && cy <= box.bottom) {
			cycleTheme(from);
		}
	};
	root.addEventListener('click', onRootClick);

	const transition = document.startViewTransition(commit);
	const run: ActiveTransition = {
		transition,
		target: nextResolved,
		mode: next,
		named,
		prevName,
		animations: [],
		onRootClick
	};
	activeRun = run;

	transition.ready
		.then(() => {
			if (activeRun !== run) return;
			if (reduce) {
				run.animations.push(
					root.animate(
						{ opacity: [0, 1] },
						{
							duration: REDUCED_DURATION_MS,
							easing: FADE_EASING,
							fill: 'both',
							pseudoElement: '::view-transition-new(root)'
						}
					)
				);
			} else {
				const origin = `${at.x}px ${at.y}px`;
				run.animations.push(
					root.animate(
						{
							clipPath: [`circle(0px at ${origin})`, `circle(${at.reach}px at ${origin})`]
						},
						{
							duration: TRANSITION_DURATION_MS,
							easing: CIRCLE_EASING,
							fill: 'both',
							pseudoElement: '::view-transition-new(root)'
						}
					)
				);
			}
		})
		.catch(() => {
			// Ignore aborted transitions.
		});

	const finish = () => {
		if (activeRun !== run) return;
		activeRun = null;
		releaseRun(run);
	};
	transition.finished.then(finish, finish);
}

function nextThemeMode(current: ThemeMode): ThemeMode {
	const index = THEME_CYCLE.indexOf(current);
	return THEME_CYCLE[(index + 1) % THEME_CYCLE.length] ?? 'system';
}

export function cycleTheme(from?: Origin): void {
	const currentMode = activeRun?.mode ?? mode;
	switchTheme(nextThemeMode(currentMode), from);
}
