<script lang="ts">
	import { AppWindow, ExternalLink } from 'lucide-svelte';

	let {
		name,
		description = '',
		homepageUrl = '',
		logoUrl = ''
	}: {
		name: string;
		description?: string;
		homepageUrl?: string;
		logoUrl?: string;
	} = $props();

	let brokenLogo = $state(false);
</script>

<div class="flex items-start gap-3.5 rounded-lg border border-border bg-bg p-3.5">
	<div
		class="flex h-10 w-10 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-border bg-surface text-fg-2"
	>
		{#if logoUrl && !brokenLogo}
			<img
				src={logoUrl}
				alt={name}
				class="h-full w-full object-cover"
				onerror={() => (brokenLogo = true)}
			/>
		{:else}
			<AppWindow size={18} aria-hidden="true" />
		{/if}
	</div>
	<div class="min-w-0 flex-1">
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-sm font-semibold text-fg">{name}</span>
			{#if homepageUrl}
				<a
					href={homepageUrl}
					target="_blank"
					rel="noopener noreferrer"
					class="inline-flex items-center gap-1 text-xs text-fg-3 transition-colors hover:text-fg"
				>
					<span class="truncate max-w-48">{homepageUrl.replace(/^https:\/\//, '')}</span>
					<ExternalLink size={11} aria-hidden="true" />
				</a>
			{/if}
		</div>
		{#if description}
			<p class="mt-1 text-xs leading-relaxed text-fg-2">{description}</p>
		{/if}
	</div>
</div>
