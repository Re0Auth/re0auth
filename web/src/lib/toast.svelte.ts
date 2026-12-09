export type ToastKind = 'success' | 'error' | 'info';

export interface ToastItem {
	id: number;
	kind: ToastKind;
	message: string;
}

let nextId = 1;
let items = $state<ToastItem[]>([]);

export function getToasts(): ToastItem[] {
	return items;
}

export function pushToast(kind: ToastKind, message: string, durationMs = 4200): number {
	const id = nextId++;
	items = [...items, { id, kind, message }];
	if (durationMs > 0 && typeof window !== 'undefined') {
		window.setTimeout(() => dismissToast(id), durationMs);
	}
	return id;
}

export function dismissToast(id: number): void {
	items = items.filter((item) => item.id !== id);
}

export const toast = {
	success: (message: string, durationMs?: number) => pushToast('success', message, durationMs),
	error: (message: string, durationMs?: number) => pushToast('error', message, durationMs),
	info: (message: string, durationMs?: number) => pushToast('info', message, durationMs)
};
