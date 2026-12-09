<script lang="ts">
	import { Check } from 'lucide-svelte';
	import { describeScope, type CatalogConnectorItem } from '#lib/api.ts';

	let {
		scopes,
		catalog = []
	}: {
		scopes: string[];
		catalog?: CatalogConnectorItem[];
	} = $props();

	const items = $derived(scopes.map((scope) => describeScope(scope, catalog)));
</script>

<ul class="divide-y divide-border overflow-hidden rounded-lg border border-border bg-surface">
	{#each items as item (item.scope)}
		<li class="flex items-start gap-3 px-3.5 py-2.5">
			<Check size={15} class="mt-0.5 shrink-0 text-success" aria-hidden="true" />
			<div class="min-w-0 flex-1">
				<div class="text-sm font-medium text-fg">{item.label}</div>
				<div class="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-fg-3">
					<code class="mono">{item.scope}</code>
					{#if item.description}
						<span>· {item.description}</span>
					{/if}
				</div>
			</div>
		</li>
	{/each}
</ul>
