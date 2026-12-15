<script lang="ts">
	import { cubicOut } from 'svelte/easing';
	import { fade, fly } from 'svelte/transition';
	import { Dialog } from 'bits-ui';
	import { X } from 'lucide-svelte';
	import type { Snippet } from 'svelte';
	import { t } from '#lib/i18n.ts';

	let {
		open = $bindable(false),
		title,
		description,
		children
	}: {
		open?: boolean;
		title: string;
		description?: string;
		children: Snippet;
	} = $props();
</script>

<Dialog.Root bind:open>
	<Dialog.Portal>
		<Dialog.Overlay forceMount>
			{#snippet child({ props, open: isOpen })}
				{#if isOpen}
					<div
						{...props}
						transition:fade={{ duration: 150 }}
						class="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px]"
					></div>
				{/if}
			{/snippet}
		</Dialog.Overlay>

		<Dialog.Content forceMount>
			{#snippet child({ props, open: isOpen })}
				{#if isOpen}
					<div
						{...props}
						transition:fly={{ y: 10, duration: 180, easing: cubicOut }}
						class="fixed top-1/2 left-1/2 z-50 w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-surface p-0 text-fg shadow-2xl outline-none dark:shadow-black/60"
					>
						<div class="max-h-[85vh] overflow-y-auto p-6">
							<div class="flex items-start justify-between gap-4">
								<div class="min-w-0">
									<Dialog.Title class="text-base font-semibold tracking-tight text-fg">
										{title}
									</Dialog.Title>
									{#if description}
										<Dialog.Description class="mt-1 text-sm text-fg-2">
											{description}
										</Dialog.Description>
									{/if}
								</div>
								<Dialog.Close
									class="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-fg-3 transition-colors hover:bg-hover hover:text-fg"
									aria-label={t('common.close')}
								>
									<X size={16} />
								</Dialog.Close>
							</div>
							<div class="mt-5">
								{@render children()}
							</div>
						</div>
					</div>
				{/if}
			{/snippet}
		</Dialog.Content>
	</Dialog.Portal>
</Dialog.Root>
