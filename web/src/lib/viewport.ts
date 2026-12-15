import type { Action } from 'svelte/action';

export interface VirtualViewportOptions {
	/**
	 * Top inset fraction of the physical viewport excluded from the virtual reading window.
	 * Default 0.10 (top 10%).
	 */
	topInset?: number;
	/**
	 * Bottom inset fraction of the physical viewport excluded from the virtual reading window.
	 * Default 0.14 (bottom 14%, forming a generous central 76% reading window).
	 */
	bottomInset?: number;
	/**
	 * Fires once when the element first enters the virtual visual viewport.
	 */
	onEnter?: () => void;
	/**
	 * Fires continuously whenever the element enters (true) or leaves (false)
	 * the virtual visual viewport.
	 */
	onChange?: (inView: boolean) => void;
}

/**
 * Virtual Visual Viewport action:
 * Tracks intersection against a tighter inner reading band of the screen rather than
 * the full physical viewport, with a bottom-of-page fallback so tail sections always activate.
 */
export const virtualViewport: Action<HTMLElement, VirtualViewportOptions> = (node, options) => {
	let enteredOnce = false;
	let currentInView = false;
	let observerInView = false;
	const continuous = Boolean(options.onChange);
	const topPct = Math.round((options.topInset ?? 0.1) * 100);
	const bottomPct = Math.round((options.bottomInset ?? 0.14) * 100);

	const emitState = (next: boolean) => {
		if (next && !enteredOnce) {
			enteredOnce = true;
			options.onEnter?.();
		}
		if (continuous && next !== currentInView) {
			currentInView = next;
			options.onChange?.(next);
		}
		if (!continuous && enteredOnce) {
			cleanup();
		}
	};

	const isBottomFallbackActive = (): boolean => {
		const doc = document.documentElement;
		const nearBottom = window.scrollY + window.innerHeight >= doc.scrollHeight - 48;
		if (!nearBottom) return false;
		const rect = node.getBoundingClientRect();
		const topBound = window.innerHeight * (options.topInset ?? 0.1);
		return rect.bottom > topBound && rect.top < window.innerHeight;
	};

	const syncState = () => {
		emitState(observerInView || isBottomFallbackActive());
	};

	if (typeof window === 'undefined') {
		return {};
	}

	if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
		options.onEnter?.();
		options.onChange?.(true);
		return {};
	}

	const observer = new IntersectionObserver(
		(entries) => {
			for (const entry of entries) {
				observerInView = entry.isIntersecting;
			}
			syncState();
		},
		{
			root: null,
			rootMargin: `-${topPct}% 0px -${bottomPct}% 0px`,
			threshold: 0.05
		}
	);

	observer.observe(node);
	window.addEventListener('scroll', syncState, { passive: true });
	const raf = window.requestAnimationFrame(syncState);

	function cleanup(): void {
		observer.disconnect();
		window.removeEventListener('scroll', syncState);
		window.cancelAnimationFrame(raf);
	}

	return {
		destroy() {
			cleanup();
		}
	};
};
