import zh from '../../../locales/zh-CN.json';
import en from '../../../locales/en.json';

export type Locale = 'zh-CN' | 'en';

const catalogs: Record<Locale, Record<string, string>> = {
	'zh-CN': zh,
	en
};

const COOKIE_NAME = 're0auth_lang';
const STORAGE_KEY = 're0auth.locale';

function readCookieLocale(): Locale | null {
	if (typeof document === 'undefined') return null;
	const match = document.cookie
		.split(';')
		.map((part) => part.trim())
		.find((part) => part.startsWith(`${COOKIE_NAME}=`));
	const value = match?.slice(COOKIE_NAME.length + 1);
	if (value === 'en') return 'en';
	if (value === 'zh-CN' || value === 'zh') return 'zh-CN';
	return null;
}

function detectInitialLocale(): Locale {
	const fromCookie = readCookieLocale();
	if (fromCookie) return fromCookie;
	if (typeof localStorage !== 'undefined') {
		const saved = localStorage.getItem(STORAGE_KEY);
		if (saved === 'en' || saved === 'zh-CN') return saved;
	}
	if (typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('en')) {
		return 'en';
	}
	return 'zh-CN';
}

let activeLocale = $state<Locale>(detectInitialLocale());

export function getLocale(): Locale {
	return activeLocale;
}

export function currentLocale(): Locale {
	return activeLocale;
}

export function setLocale(locale: Locale): void {
	activeLocale = locale;
	if (typeof document !== 'undefined') {
		document.cookie = `${COOKIE_NAME}=${locale}; Path=/; Max-Age=31536000; SameSite=Lax`;
		document.documentElement.lang = locale;
	}
	if (typeof localStorage !== 'undefined') {
		localStorage.setItem(STORAGE_KEY, locale);
	}
}

export function hasKey(key: string): boolean {
	return Object.prototype.hasOwnProperty.call(catalogs[activeLocale], key);
}

export function t(key: string, vars?: Record<string, string | number>): string {
	let template = catalogs[activeLocale][key] ?? catalogs['zh-CN'][key] ?? key;
	if (vars) {
		for (const [name, value] of Object.entries(vars)) {
			template = template.replaceAll(`{${name}}`, String(value));
		}
	}
	return template;
}

export function formatDate(unixSeconds: number): string {
	return new Intl.DateTimeFormat(activeLocale === 'en' ? 'en-US' : 'zh-CN', {
		year: 'numeric',
		month: 'short',
		day: 'numeric'
	}).format(new Date(unixSeconds * 1000));
}

export function formatTime(unixSeconds: number): string {
	return new Intl.DateTimeFormat(activeLocale === 'en' ? 'en-US' : 'zh-CN', {
		hour: '2-digit',
		minute: '2-digit'
	}).format(new Date(unixSeconds * 1000));
}

export function formatDateTime(unixSeconds: number): string {
	return new Intl.DateTimeFormat(activeLocale === 'en' ? 'en-US' : 'zh-CN', {
		year: 'numeric',
		month: 'short',
		day: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	}).format(new Date(unixSeconds * 1000));
}

export function formatRelative(unixSeconds: number): string {
	const diff = unixSeconds - Math.floor(Date.now() / 1000);
	const abs = Math.abs(diff);
	const rtf = new Intl.RelativeTimeFormat(activeLocale === 'en' ? 'en-US' : 'zh-CN', {
		numeric: 'auto'
	});
	if (abs < 60) return rtf.format(Math.round(diff), 'second');
	if (abs < 3600) return rtf.format(Math.round(diff / 60), 'minute');
	if (abs < 86400) return rtf.format(Math.round(diff / 3600), 'hour');
	return rtf.format(Math.round(diff / 86400), 'day');
}
