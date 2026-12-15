<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		width = 'default',
		children
	}: { width?: 'narrow' | 'default' | 'wide'; children: Snippet } = $props();
</script>

<div class={width === 'narrow' ? 'mx-auto max-w-4xl py-2' : ''}>
	{@render children()}
</div>
