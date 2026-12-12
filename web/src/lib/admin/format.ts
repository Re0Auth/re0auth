import { formatDateTime } from '#lib/i18n.ts';

export function formatTime(unix: number | null | undefined): string {
	if (unix === null || unix === undefined) return '—';
	return formatDateTime(unix);
}

export function shortId(
	value: string | null | undefined,
	head = 8,
	tail = 6
): string {
	if (!value) return '—';
	if (value.length <= head + tail + 3) return value;
	return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function formatJsonDetail(raw: string): string {
	try {
		return JSON.stringify(JSON.parse(raw), null, 2);
	} catch {
		return raw;
	}
}

export async function copyText(value: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(value);
		return true;
	} catch {
		return false;
	}
}
