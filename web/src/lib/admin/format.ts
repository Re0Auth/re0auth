import { formatDateTime } from '#lib/i18n.ts';

export function formatTime(unix: number | null | undefined): string {
	if (unix === null || unix === undefined) return '—';
	return formatDateTime(unix);
}

export async function copyText(value: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(value);
		return true;
	} catch {
		return false;
	}
}
