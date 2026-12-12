<script lang="ts">
	import { hasKey, t } from '#lib/i18n.ts';

	let {
		status,
		label = ''
	}: {
		status: string;
		label?: string;
	} = $props();

	const tone = $derived.by(() => {
		switch (status) {
			case 'active':
			case 'approved':
			case 'success':
				return 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
			case 'needs_reauth':
			case 'pending':
			case 'suspended':
			case 'warn':
				return 'border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300';
			case 'revoked':
			case 'banned':
			case 'failure':
			case 'high':
				return 'border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-300';
			case 'admin':
			case 'fact':
				return 'border-blue-500/25 bg-blue-500/10 text-blue-700 dark:text-blue-300';
			default:
				return 'border-border bg-surface-2 text-fg-2';
		}
	});

	const text = $derived(label || (hasKey(`status.${status}`) ? t(`status.${status}`) : status));
</script>

<span
	class="inline-flex shrink-0 items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium leading-4 {tone}"
>
	{text}
</span>
