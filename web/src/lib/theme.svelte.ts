export type ThemeMode = 'light' | 'dark' | 'system';

const THEME_ORDER: ThemeMode[] = ['light', 'dark', 'system'];

let mode = $state<ThemeMode>('system');

export function getThemeMode(): ThemeMode {
	return mode;
}

export function applyTheme(next: ThemeMode): void {
	mode = next;
	if (typeof document === 'undefined') return;
	const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
	const resolved = next === 'system' ? (prefersDark ? 'dark' : 'light') : next;
	document.documentElement.dataset.themeMode = next;
	document.documentElement.dataset.theme = resolved;
}

export function initTheme(): void {
	if (typeof document === 'undefined') return;
	const current = document.documentElement.dataset.themeMode as ThemeMode | undefined;
	if (current && THEME_ORDER.includes(current)) {
		mode = current;
		return;
	}
	const stored = localStorage.getItem('theme') as ThemeMode | null;
	if (stored && THEME_ORDER.includes(stored)) {
		applyTheme(stored);
	}
}

export function cycleTheme(): void {
	const next = THEME_ORDER[(THEME_ORDER.indexOf(mode) + 1) % THEME_ORDER.length] ?? 'system';
	if (typeof localStorage !== 'undefined') {
		localStorage.setItem('theme', next);
	}
	applyTheme(next);
}
