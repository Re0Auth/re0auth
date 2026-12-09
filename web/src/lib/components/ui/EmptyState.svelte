<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		title,
		description = '',
		action
	}: {
		title: string;
		description?: string;
		action?: Snippet;
	} = $props();
</script>

<div class="surface-card flex flex-col items-center justify-center px-6 py-12 text-center">
	<p class="text-sm font-medium text-fg">{title}</p>
	{#if description}
		<p class="mt-1.5 max-w-sm text-sm text-fg-2">{description}</p>
	{/if}
	{#if action}
		<div class="mt-4">
			{@render action()}
		</div>
	{/if}
</div>
