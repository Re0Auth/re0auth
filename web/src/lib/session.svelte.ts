import { goto } from '$app/navigation';
import { apiGet, apiPostNoContent, meSchema, type Me } from '#lib/api.ts';
import { t } from '#lib/i18n.ts';
import { toast } from '#lib/toast.svelte.ts';

let currentSession = $state<Me | null>(null);
let loaded = $state(false);
let inflight: Promise<Me | null> | null = null;

export function getSession(): Me | null {
	return currentSession;
}

export function isSessionLoaded(): boolean {
	return loaded;
}

export function setSession(next: Me | null): void {
	currentSession = next;
	loaded = true;
}

export function clearSession(): void {
	currentSession = null;
	loaded = true;
}

export async function ensureSession(force = false): Promise<Me | null> {
	if (!force && loaded) {
		return currentSession;
	}
	if (!force && inflight) {
		return inflight;
	}
	const task = apiGet('/api/me', meSchema)
		.then((res) => {
			currentSession = res;
			loaded = true;
			return res;
		})
		.catch(() => {
			currentSession = null;
			loaded = true;
			return null;
		})
		.finally(() => {
			if (inflight === task) {
				inflight = null;
			}
		});
	inflight = task;
	return task;
}

export async function completeSignOut(message = t('login.signedOut')): Promise<void> {
	const needsNav = typeof window !== 'undefined' && window.location.pathname !== '/';
	clearSession();
	if (needsNav) {
		await goto('/');
		window.setTimeout(() => toast.success(message), 140);
	} else {
		toast.success(message);
	}
}

export async function signOutSession(): Promise<void> {
	await apiPostNoContent('/api/logout');
	await completeSignOut();
}
