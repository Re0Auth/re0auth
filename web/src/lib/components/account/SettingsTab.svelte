<script lang="ts">
	import { apiDelete, errorMessage, updateMe, type Me } from '#lib/api.ts';
	import ConfirmDialog from '#lib/components/ui/ConfirmDialog.svelte';
	import CopyButton from '#lib/components/ui/CopyButton.svelte';
	import { t } from '#lib/i18n.ts';
	import { completeSignOut } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let {
		me,
		onUpdated
	}: {
		me: Me;
		onUpdated: () => Promise<void> | void;
	} = $props();

	let displayName = $state('');
	let saving = $state(false);
	let deleteOpen = $state(false);
	let confirmText = $state('');
	let deleting = $state(false);

	$effect(() => {
		displayName = me.user.display_name;
	});

	async function saveProfile(): Promise<void> {
		const trimmed = displayName.trim();
		if (!trimmed || saving) return;
		saving = true;
		try {
			await updateMe(trimmed);
			await onUpdated();
			toast.success(t('account.settings.profileSaved'));
		} catch (err) {
			toast.error(errorMessage(err));
		} finally {
			saving = false;
		}
	}

	async function deleteAccount(): Promise<void> {
		if (confirmText.trim() !== me.user.display_name || deleting) return;
		deleting = true;
		try {
			await apiDelete('/api/me');
			await completeSignOut();
		} catch (err) {
			toast.error(errorMessage(err));
			deleting = false;
		}
	}
</script>

<div class="space-y-6">
	<section class="surface-card p-5">
		<h2 class="text-base font-semibold text-fg">{t('account.settings.profileTitle')}</h2>
		<form
			class="mt-4 space-y-4"
			onsubmit={(e) => {
				e.preventDefault();
				saveProfile();
			}}
		>
			<div class="grid gap-4 sm:grid-cols-2">
				<div>
					<label class="mb-1.5 block text-sm font-medium text-fg" for="profile-display-name">
						{t('account.settings.displayName')}
					</label>
					<input
						id="profile-display-name"
						class="input"
						type="text"
						maxlength={64}
						required
						bind:value={displayName}
					/>
				</div>

				<div>
					<div class="mb-1.5 block text-sm font-medium text-fg">{t('account.settings.userId')}</div>
					<div class="flex items-center gap-2">
						<code class="mono input flex items-center truncate bg-bg text-xs text-fg-2">
							{me.user.id}
						</code>
						<CopyButton value={me.user.id} />
					</div>
				</div>
			</div>

			<div class="flex justify-end">
				<button
					type="submit"
					class="btn-primary compact"
					disabled={saving || !displayName.trim() || displayName.trim() === me.user.display_name}
				>
					{saving ? t('common.saving') : t('common.save')}
				</button>
			</div>
		</form>
	</section>

	<section class="rounded-xl border border-rose-500/30 bg-rose-500/5 p-5">
		<div class="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
			<div>
				<h2 class="text-base font-semibold text-danger">{t('account.settings.dangerTitle')}</h2>
				<p class="mt-1 text-sm text-fg-2">{t('account.settings.dangerDesc')}</p>
			</div>
			<button
				type="button"
				class="btn-danger compact shrink-0"
				onclick={() => {
					confirmText = '';
					deleteOpen = true;
				}}
			>
				{t('account.settings.deleteBtn')}
			</button>
		</div>
	</section>
</div>

<ConfirmDialog
	bind:open={deleteOpen}
	title={t('account.settings.deleteTitle')}
	description={t('account.settings.deleteDesc')}
	confirmLabel={t('account.settings.deleteBtn')}
	danger
	busy={deleting}
	confirmDisabled={confirmText.trim() !== me.user.display_name}
	onConfirm={deleteAccount}
>
	{#snippet extra()}
		<div>
			<label class="mb-1.5 block text-xs font-medium text-fg-2" for="delete-account-confirm">
				{t('account.settings.deleteConfirmLabel', { name: me.user.display_name })}
			</label>
			<input
				id="delete-account-confirm"
				type="text"
				class="input"
				autocomplete="off"
				bind:value={confirmText}
			/>
		</div>
	{/snippet}
</ConfirmDialog>
