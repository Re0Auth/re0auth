import { z } from 'zod';
import { hasKey, t } from '#lib/i18n.ts';

export class ApiError extends Error {
	status: number;
	code: string;

	constructor(status: number, code: string, message: string) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
	}
}

export const providerSchema = z.object({
	name: z.string(),
	display_name: z.string()
});

export const providersSchema = z.object({
	providers: z.array(providerSchema)
});

export type Provider = z.infer<typeof providerSchema>;

export const missingBindingSchema = z.object({
	upstream_id: z.string(),
	display_name: z.string(),
	oauth: z.boolean(),
	token: z.boolean(),
	token_guide: z.string().nullable(),
	scopes: z.array(z.string())
});

export type MissingBinding = z.infer<typeof missingBindingSchema>;

export const pendingSchema = z.object({
	request_id: z.string(),
	client_id: z.string(),
	client_name: z.string(),
	client_description: z.string(),
	client_homepage_url: z.string(),
	client_logo_url: z.string(),
	redirect_uri: z.string().url(),
	scopes: z.array(z.string()),
	expires_at: z.number().int().nonnegative(),
	// Advisory: which upstreams the requested scopes need that this user has not
	// connected. The consent screen offers the missing step; the data plane
	// re-checks the binding on every read regardless.
	missing_bindings: z.array(missingBindingSchema)
});

export const pendingDeviceSchema = z.object({
	user_code: z.string(),
	client_id: z.string(),
	client_name: z.string(),
	client_description: z.string(),
	client_homepage_url: z.string(),
	client_logo_url: z.string(),
	scopes: z.array(z.string()),
	missing_bindings: z.array(missingBindingSchema),
	expires_at: z.number().int().nonnegative()
});

export const onboardingSchema = z.object({
	provider: z.string(),
	display_name: z.string(),
	return_to: z.string(),
	expires_at: z.number().int().nonnegative()
});

export const sessionItemSchema = z.object({
	id: z.string(),
	current: z.boolean(),
	user_agent: z.string(),
	ip_prefix: z.string(),
	created_at: z.number().int().nonnegative(),
	last_seen_at: z.number().int().nonnegative(),
	expires_at: z.number().int().nonnegative()
});

export const activityItemSchema = z.object({
	id: z.string(),
	action: z.string(),
	occurred_at: z.number().int().nonnegative(),
	target: z.string(),
	client_id: z.string().nullable(),
	outcome: z.string(),
	detail: z.string()
});

export type PendingConsent = z.infer<typeof pendingSchema>;

export const consentResultSchema = z.object({
	redirect_to: z.string().url()
});

export const userSchema = z.object({
	id: z.string(),
	display_name: z.string(),
	// 仅用于决定是否显示管理入口；真正的权限由服务端判定
	role: z.enum(['user', 'admin'])
});

export const meSchema = z.object({
	user: userSchema,
	csrf_token: z.string()
});

export const authorizationSchema = z.object({
	client_id: z.string(),
	client_name: z.string(),
	scopes: z.array(z.string()),
	created_at: z.number().int().nonnegative(),
	updated_at: z.number().int().nonnegative()
});

export const authorizationsSchema = z.array(authorizationSchema);

export const bindingSchema = z.object({
	id: z.string(),
	connector: z.string(),
	upstream_user_id: z.string(),
	upstream_display_name: z.string(),
	account_label: z.string(),
	is_default: z.boolean(),
	status: z.string(),
	created_at: z.number().int().nonnegative(),
	updated_at: z.number().int().nonnegative(),
	last_refreshed_at: z.number().int().nonnegative().nullable(),
	last_error_code: z.string().nullable()
});

export const bindingsSchema = z.array(bindingSchema);

export const bindingStartSchema = z.object({
	authorization_url: z.string().url()
});

export const bindableUpstreamSchema = z.object({
	id: z.string(),
	display_name: z.string(),
	oauth: z.boolean(),
	token: z.boolean(),
	token_guide: z.string().nullable()
});

export const bindableUpstreamsSchema = z.object({
	upstreams: z.array(bindableUpstreamSchema)
});

export const tokenBindingSchema = z.object({
	upstream: z.string(),
	rebound: z.boolean()
});

export type BindableUpstream = z.infer<typeof bindableUpstreamSchema>;

export const identitySchema = z.object({
	id: z.string(),
	provider: z.string(),
	display_label: z.string(),
	issuer: z.string()
});

export const identitiesSchema = z.array(identitySchema);

export const identityAttachStartSchema = z.object({
	authorization_url: z.string().url()
});

export const failedRevocationSchema = z.object({
	id: z.string(),
	upstream: z.string(),
	reason: z.string()
});

export const bindingRevocationSchema = z.object({
	revoked: z.number().int().nonnegative(),
	queued: z.number().int().nonnegative(),
	failed: z.array(failedRevocationSchema),
	promoted_default_id: z.string().nullable()
});

// ---- 管理 API -----------------------------------------------------------
// 字段与 re0auth_app::admin_service 的视图一一对应：
// archtest 的 *_matches_the_spa_schema 会逐字段比对，改名会红。

export const adminStatsSchema = z.object({
	users: z.number().int().nonnegative(),
	clients: z.number().int().nonnegative(),
	active_bindings: z.number().int().nonnegative(),
	audit_records: z.number().int().nonnegative()
});

export type AdminStats = z.infer<typeof adminStatsSchema>;

export const adminClientSchema = z.object({
	id: z.string(),
	name: z.string(),
	description: z.string(),
	homepage_url: z.string(),
	logo_url: z.string(),
	redirect_uris: z.array(z.string()),
	allowed_scopes: z.array(z.string()),
	raw_access: z.boolean(),
	status: z.string(),
	has_secret: z.boolean(),
	created_at: z.number().int().nonnegative(),
	updated_at: z.number().int().nonnegative()
});

export const adminClientPageSchema = z.object({
	items: z.array(adminClientSchema),
	next_cursor: z.string().nullable()
});

export const createdClientSchema = z.object({
	id: z.string(),
	secret: z.string().nullable()
});

export const rotatedSecretSchema = z.object({
	id: z.string(),
	secret: z.string()
});

export const adminUserSchema = z.object({
	id: z.string(),
	display_name: z.string(),
	role: z.string(),
	status: z.string(),
	created_at: z.number().int().nonnegative(),
	updated_at: z.number().int().nonnegative()
});

export const adminUserPageSchema = z.object({
	items: z.array(adminUserSchema),
	next_cursor: z.string().nullable()
});

export const adminResourceSchema = z.object({
	name: z.string(),
	path: z.string(),
	scope: z.string(),
	method: z.string(),
	idempotent: z.boolean()
});

export const adminConnectorSchema = z.object({
	id: z.string(),
	name: z.string(),
	display_name: z.string(),
	base_url: z.string(),
	allow_private_net: z.boolean(),
	allow_link_local_metadata: z.boolean(),
	resources: z.array(adminResourceSchema)
});

export const adminConnectorPageSchema = z.object({
	items: z.array(adminConnectorSchema),
	next_cursor: z.string().nullable()
});

export const adminBindingSchema = z.object({
	id: z.string(),
	user_id: z.string(),
	connector: z.string(),
	upstream_user_id: z.string(),
	status: z.string(),
	created_at: z.number().int().nonnegative(),
	updated_at: z.number().int().nonnegative(),
	last_refreshed_at: z.number().int().nonnegative().nullable(),
	last_error_code: z.string().nullable()
});

export const adminBindingPageSchema = z.object({
	items: z.array(adminBindingSchema),
	next_cursor: z.string().nullable()
});

export const adminAuditSchema = z.object({
	id: z.string(),
	occurred_at: z.number().int().nonnegative(),
	actor_user_id: z.string().nullable(),
	client_id: z.string().nullable(),
	action: z.string(),
	target: z.string(),
	outcome: z.string(),
	severity: z.string(),
	request_id: z.string().nullable(),
	tier: z.string(),
	detail: z.string()
});

export const adminAuditPageSchema = z.object({
	items: z.array(adminAuditSchema),
	next_cursor: z.string().nullable()
});

export type AdminClient = z.infer<typeof adminClientSchema>;
export type AdminUser = z.infer<typeof adminUserSchema>;
export type AdminConnector = z.infer<typeof adminConnectorSchema>;
export type AdminBinding = z.infer<typeof adminBindingSchema>;
export type AdminAudit = z.infer<typeof adminAuditSchema>;


export type Me = z.infer<typeof meSchema>;
export type Authorization = z.infer<typeof authorizationSchema>;
export type Binding = z.infer<typeof bindingSchema>;
export type Identity = z.infer<typeof identitySchema>;

// Two error shapes reach the SPA, and which one applies depends on the endpoint
// rather than on the failure: the OAuth protocol endpoints answer RFC 6749
// (`error` / `error_description`), while the gateway and session APIs answer
// RFC 9457 problem details (`code` / `detail`).
const oauthErrorSchema = z.object({
	error: z.string(),
	error_description: z.string().optional()
});

const problemSchema = z.object({
	code: z.string(),
	detail: z.string().optional()
});

function csrfToken(): string | null {
	// 与后端 secure_cookies 对齐：https 用 __Host- 前缀
	const prefix = location.protocol === 'https:' ? '__Host-re0auth_csrf=' : 're0auth_csrf=';
	const value = document.cookie
		.split(';')
		.map((part) => part.trim())
		.find((part) => part.startsWith(prefix));
	return value ? decodeURIComponent(value.slice(prefix.length)) : null;
}

async function decodeError(response: Response): Promise<ApiError> {
	let code = `http_${response.status}`;
	let message = response.statusText || t('errors.requestFailed');
	try {
		const body = await response.json();
		const oauth = oauthErrorSchema.safeParse(body);
		if (oauth.success) {
			code = oauth.data.error;
			message = oauth.data.error_description ?? message;
		} else {
			const problem = problemSchema.parse(body);
			code = problem.code;
			message = problem.detail ?? message;
		}
	} catch {
		// Keep the HTTP fallback when the response is not our JSON error shape.
	}
	return new ApiError(response.status, code, message);
}

async function decode<T>(response: Response, schema: z.ZodType<T>): Promise<T> {
	if (!response.ok) {
		throw await decodeError(response);
	}
	return schema.parse(await response.json());
}

export async function apiGet<T>(path: string, schema: z.ZodType<T>): Promise<T> {
	const response = await fetch(path, {
		credentials: 'include',
		headers: { Accept: 'application/json' }
	});
	return decode(response, schema);
}

function requireCsrf(): string {
	const csrf = csrfToken();
	if (!csrf) {
		throw new ApiError(401, 'missing_csrf', t('errors.missingCsrf'));
	}
	return csrf;
}

async function send(
	path: string,
	method: 'POST' | 'PATCH' | 'DELETE',
	body?: unknown
): Promise<Response> {
	const headers: Record<string, string> = {
		Accept: 'application/json',
		'X-CSRF-Token': requireCsrf()
	};
	if (body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}
	const response = await fetch(path, {
		method,
		credentials: 'include',
		headers,
		body: body === undefined ? undefined : JSON.stringify(body)
	});
	if (!response.ok) {
		throw await decodeError(response);
	}
	return response;
}

export async function apiPost<T>(
	path: string,
	body: unknown,
	schema: z.ZodType<T>
): Promise<T> {
	const response = await send(path, 'POST', body);
	return schema.parse(await response.json());
}

export async function apiPostNoContent(path: string, body?: unknown): Promise<void> {
	const response = await send(path, 'POST', body);
	await response.body?.cancel();
}

export async function apiPatch<T>(
	path: string,
	body: unknown,
	schema: z.ZodType<T>
): Promise<T> {
	const response = await send(path, 'PATCH', body);
	return schema.parse(await response.json());
}

export async function apiDelete(path: string): Promise<void> {
	const response = await send(path, 'DELETE');
	await response.body?.cancel();
}

export async function apiDeleteJson<T>(path: string, schema: z.ZodType<T>): Promise<T> {
	const response = await send(path, 'DELETE');
	return schema.parse(await response.json());
}

export async function fetchProviders(): Promise<Provider[]> {
	const body = await apiGet('/api/auth/providers', providersSchema);
	return body.providers;
}

/// Starts the IdP redirect directly. `idp` is required when several providers
/// are configured; the login page supplies it from the selector.
export function startLogin(returnTo: string, idp?: string): void {
	const query = new URLSearchParams({ return_to: returnTo });
	if (idp) query.set('idp', idp);
	window.location.assign(`/auth/login?${query.toString()}`);
}

/// Sends the browser to the login selector rather than guessing a provider.
export function openLogin(returnTo: string): void {
	const query = new URLSearchParams({ return_to: returnTo });
	window.location.assign(`/login?${query.toString()}`);
}

/// Adds the "just signed in" marker to a local path we will land on.
///
/// The value travels inside `return_to`, which the server validates as a local
/// path; a non-local value is passed through untouched so that rejection still
/// happens on the server rather than being silently rewritten here.
export function withLoginFlag(path: string): string {
	if (!path.startsWith('/') || path.startsWith('//')) return path;
	const url = new URL(path, window.location.origin);
	url.searchParams.set('login', 'ok');
	return `${url.pathname}${url.search}${url.hash}`;
}

export function currentLocation(): string {
	return `${window.location.pathname}${window.location.search}${window.location.hash}`;
}

export function readQuery(name: string): string {
	return new URLSearchParams(window.location.search).get(name) ?? '';
}

export function codeMessage(code: string, fallback?: string): string {
	const key = `errors.${code}`;
	if (hasKey(key)) return t(key);
	if (hasKey(code)) return t(code);
	return fallback || t('errors.requestFailed');
}

export function errorMessage(error: unknown): string {
	if (error instanceof ApiError) {
		return codeMessage(error.code, error.message);
	}
	if (error instanceof Error && error.message) {
		return error.message;
	}
	return t('errors.requestFailed');
}

export type PendingDevice = z.infer<typeof pendingDeviceSchema>;
export type OnboardingView = z.infer<typeof onboardingSchema>;
export type SessionItem = z.infer<typeof sessionItemSchema>;
export type ActivityItem = z.infer<typeof activityItemSchema>;
export type BindingRevocation = z.infer<typeof bindingRevocationSchema>;

export interface CatalogResourceItem {
	name: string;
	method: string;
	upstream_method: string;
	scope: string;
	path: string;
	raw_path: string;
	response: string;
	shared: boolean;
	paginated: boolean;
}

export interface CatalogConnectorItem {
	id: string;
	display_name: string;
	bindable: boolean;
	openapi_public: boolean;
	resources: CatalogResourceItem[];
}

export interface CatalogResponse {
	connectors: CatalogConnectorItem[];
}

const onboardingOutcomeSchema = z.object({
	redirect_to: z.string()
});

async function sendPublicPost(path: string, body?: unknown): Promise<Response> {
	const headers: Record<string, string> = { Accept: 'application/json' };
	if (body !== undefined) {
		headers['Content-Type'] = 'application/json';
	}
	const response = await fetch(path, {
		method: 'POST',
		credentials: 'include',
		headers,
		body: body === undefined ? undefined : JSON.stringify(body)
	});
	if (!response.ok) {
		throw await decodeError(response);
	}
	return response;
}

export async function getOnboarding(): Promise<OnboardingView> {
	return apiGet('/api/onboarding', onboardingSchema);
}

export async function completeOnboarding(displayName: string): Promise<{ redirect_to: string }> {
	const response = await sendPublicPost('/api/onboarding/complete', { display_name: displayName });
	return onboardingOutcomeSchema.parse(await response.json());
}

export async function claimOnboarding(): Promise<{ redirect_to: string }> {
	return apiPost('/api/onboarding/claim', undefined, onboardingOutcomeSchema);
}

export async function cancelOnboarding(): Promise<void> {
	const response = await sendPublicPost('/api/onboarding/cancel');
	await response.body?.cancel();
}

export async function updateMe(displayName: string): Promise<z.infer<typeof userSchema>> {
	return apiPatch('/api/me', { display_name: displayName }, userSchema);
}

export async function listSessions(): Promise<SessionItem[]> {
	return apiGet('/api/me/sessions', z.array(sessionItemSchema));
}

export async function revokeSession(id: string): Promise<void> {
	return apiDelete(`/api/me/sessions/${encodeURIComponent(id)}`);
}

export async function listActivity(limit = 50): Promise<ActivityItem[]> {
	return apiGet(`/api/me/activity?limit=${limit}`, z.array(activityItemSchema));
}

export async function getMeCatalog(): Promise<CatalogResponse> {
	const response = await fetch('/api/me/catalog', {
		credentials: 'include',
		headers: { Accept: 'application/json' }
	});
	if (!response.ok) {
		throw await decodeError(response);
	}
	return (await response.json()) as CatalogResponse;
}

export async function updateBindingMeta(
	id: string,
	patch: { account_label?: string; is_default?: boolean }
): Promise<Binding> {
	return apiPatch(`/api/me/bindings/${encodeURIComponent(id)}`, patch, bindingSchema);
}

export async function getPendingDevice(userCode: string): Promise<PendingDevice> {
	const query = new URLSearchParams({ user_code: userCode });
	return apiGet(`/api/device/pending?${query.toString()}`, pendingDeviceSchema);
}

export async function decideDevice(
	userCode: string,
	decision: 'approve' | 'deny'
): Promise<void> {
	return apiPostNoContent('/api/device/decide', { user_code: userCode, decision });
}

export async function triggerKillswitch(userId?: string): Promise<BindingRevocation> {
	return apiPost('/api/admin/killswitch', userId ? { user_id: userId } : {}, bindingRevocationSchema);
}

export function describeScope(
	scope: string,
	catalog?: CatalogConnectorItem[]
): { scope: string; label: string; description: string } {
	if (scope === 'openid') {
		return { scope, label: t('scopes.openid.label'), description: t('scopes.openid.desc') };
	}
	if (scope === 'profile') {
		return { scope, label: t('scopes.profile.label'), description: t('scopes.profile.desc') };
	}
	if (scope === 'offline_access') {
		return {
			scope,
			label: t('scopes.offline_access.label'),
			description: t('scopes.offline_access.desc')
		};
	}
	if (catalog) {
		for (const connector of catalog) {
			for (const resource of connector.resources) {
				if (resource.scope === scope) {
					return {
						scope,
						label: t('scopes.readResource', {
							connector: connector.display_name || connector.id,
							resource: resource.name
						}),
						description: `${resource.method} ${resource.path}`
					};
				}
			}
		}
	}
	return { scope, label: scope, description: '' };
}
