export function prefersReducedMotion(): boolean {
	return (
		typeof window !== 'undefined' &&
		window.matchMedia('(prefers-reduced-motion: reduce)').matches
	);
}

export function motionSafe<T extends { duration: number }>(params: T): T {
	return prefersReducedMotion() ? ({ duration: 0 } as T) : params;
}
