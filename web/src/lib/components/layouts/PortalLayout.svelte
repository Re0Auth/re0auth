<script lang="ts">
	import type { Snippet } from 'svelte';
	import SiteLayout from './SiteLayout.svelte';

	let { children }: { children: Snippet } = $props();
</script>

<SiteLayout>
	{@render children()}
</SiteLayout>
