<script lang="ts">
	import { AlertTriangle, ExternalLink, Key } from 'lucide-svelte';
	import {
		apiPost,
		bindingStartSchema,
		currentLocation,
		errorMessage,
		tokenBindingSchema,
		type MissingBinding
	} from '#lib/api.ts';
	import { t } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let {
		missing,
		returnTo = '',
		onBound
	}: {
		missing: MissingBinding[];
		returnTo?: string;
		onBound?: () => Promise<void> | void;
	} = $props();

	let busyUpstream = $state('');
	let tokenOpenFor = $state('');
	let tokenValue = $state('');
	let tokenError = $state('');

	async function startOAuthBind(upstreamId: string): Promise<void> {
		busyUpstream = upstreamId;
		try {
			const res = await apiPost(
				'/api/me/bindings/begin',
				{
					upstream: upstreamId,
					return_to: returnTo || currentLocation()
				},
				bindingStartSchema
			);
			window.location.assign(res.authorization_url);
		} catch (err) {
			toast.error(errorMessage(err));
			busyUpstream = '';
		}
	}

	async function submitTokenBind(upstreamId: string): Promise<void> {
		if (!tokenValue.trim()) return;
		busyUpstream = upstreamId;
		tokenError = '';
		try {
			await apiPost(
				'/api/me/bindings/token',
				{
					upstream: upstreamId,
					token: tokenValue.trim()
				},
				tokenBindingSchema
			);
			tokenOpenFor = '';
			tokenValue = '';
			await onBound?.();
		} catch (err) {
			tokenError = errorMessage(err);
		} finally {
			busyUpstream = '';
		}
	}
</script>

{#if missing.length > 0}
	<div class="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5">
		<div class="flex items-start gap-2.5 text-sm font-medium text-amber-800 dark:text-amber-300">
			<AlertTriangle size={16} class="mt-0.5 shrink-0" aria-hidden="true" />
			<div>
				<p>{t('consent.missingTitle')}</p>
				<p class="mt-0.5 text-xs font-normal text-amber-700/90 dark:text-amber-300/80">
					{t('consent.missingDesc')}
				</p>
			</div>
		</div>

		<div class="mt-3 grid gap-2.5">
			{#each missing as item (item.upstream_id)}
				<div class="rounded-md border border-border bg-surface p-3">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<div class="text-sm font-medium text-fg">{item.display_name || item.upstream_id}</div>
							<div class="mono text-xs text-fg-3">{item.scopes.join(', ')}</div>
						</div>
						<div class="flex items-center gap-2">
							{#if item.oauth}
								<button
									type="button"
									class="btn-secondary compact"
									disabled={busyUpstream === item.upstream_id}
									onclick={() => startOAuthBind(item.upstream_id)}
								>
									<ExternalLink size={13} aria-hidden="true" />
									<span>{t('consent.connectOAuth')}</span>
								</button>
							{/if}
							{#if item.token}
								<button
									type="button"
									class="btn-secondary compact"
									disabled={busyUpstream === item.upstream_id}
									onclick={() => {
										tokenOpenFor = tokenOpenFor === item.upstream_id ? '' : item.upstream_id;
										tokenValue = '';
										tokenError = '';
									}}
								>
									<Key size={13} aria-hidden="true" />
									<span>{t('consent.connectToken')}</span>
								</button>
							{/if}
						</div>
					</div>

					{#if tokenOpenFor === item.upstream_id}
						<form
							class="mt-3 space-y-2.5 border-t border-border pt-3"
							onsubmit={(e) => {
								e.preventDefault();
								submitTokenBind(item.upstream_id);
							}}
						>
							{#if item.token_guide}
								<p class="text-xs leading-relaxed text-fg-2">{item.token_guide}</p>
							{/if}
							<div class="flex gap-2">
								<input
									type="password"
									class="input mono"
									autocomplete="off"
									placeholder={t('consent.tokenPlaceholder')}
									bind:value={tokenValue}
								/>
								<button
									type="submit"
									class="btn-primary compact shrink-0"
									disabled={busyUpstream === item.upstream_id || !tokenValue.trim()}
								>
									{busyUpstream === item.upstream_id ? t('common.submitting') : t('consent.tokenSubmit')}
								</button>
							</div>
							{#if tokenError}
								<p class="text-xs text-danger">{tokenError}</p>
							{/if}
						</form>
					{/if}
				</div>
			{/each}
		</div>
	</div>
{/if}
