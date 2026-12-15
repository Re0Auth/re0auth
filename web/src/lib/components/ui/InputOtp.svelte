<script lang="ts">
	interface Props {
		id?: string;
		name?: string;
		length?: number;
		groups?: number[];
		value?: string;
		uppercase?: boolean;
		invalid?: boolean;
		disabled?: boolean;
		autofocus?: boolean;
		label?: string;
		ariaLabel?: string;
		onvaluechange?: (value: string) => void;
		oncomplete?: (value: string) => void;
	}

	let {
		id = 'input-otp',
		name,
		length = 8,
		groups = [4, 4],
		value = '',
		uppercase = true,
		invalid = false,
		disabled = false,
		autofocus = false,
		label,
		ariaLabel,
		onvaluechange,
		oncomplete
	}: Props = $props();

	let rowEl = $state<HTMLDivElement>();
	let inputEl = $state<HTMLInputElement>();
	let focused = $state(false);
	let allSelected = $state(false);
	let wasInvalid = false;

	function sanitize(raw: string): string {
		let clean = raw.normalize('NFKC').replace(/[^a-zA-Z0-9]/g, '');
		if (uppercase) clean = clean.toUpperCase();
		return Array.from(clean).slice(0, length).join('');
	}

	const cleanValue = $derived(sanitize(value));
	const chars = $derived(Array.from(cleanValue));
	const activeIndex = $derived(focused ? Math.min(chars.length, length - 1) : -1);

	const breakAfter = $derived.by(() => {
		const set = new Set<number>();
		if (groups.length > 1) {
			let at = 0;
			for (const g of groups.slice(0, -1)) {
				at += g;
				if (at > 0 && at < length) set.add(at - 1);
			}
		}
		return set;
	});

	$effect(() => {
		if (autofocus && inputEl && !disabled) {
			inputEl.focus();
		}
	});

	$effect(() => {
		if (invalid && !wasInvalid && rowEl) {
			const reduce =
				typeof window !== 'undefined' &&
				window.matchMedia('(prefers-reduced-motion: reduce)').matches;
			if (!reduce) {
				rowEl.animate(
					[
						{ transform: 'translateX(0px)' },
						{ transform: 'translateX(-6px)' },
						{ transform: 'translateX(5px)' },
						{ transform: 'translateX(-3px)' },
						{ transform: 'translateX(2px)' },
						{ transform: 'translateX(0px)' }
					],
					{ duration: 320, easing: 'ease-out' }
				);
			}
		}
		wasInvalid = invalid;
	});

	function handleInput(event: Event): void {
		const el = event.currentTarget as HTMLInputElement;
		const next = sanitize(el.value);
		if (el.value !== next) {
			el.value = next;
		}
		allSelected = false;
		if (next !== cleanValue) {
			onvaluechange?.(next);
			if (next.length === length) {
				oncomplete?.(next);
			}
		}
	}

	function handleSelect(event: Event): void {
		const el = event.currentTarget as HTMLInputElement;
		const end = el.value.length;
		const whole = end > 0 && el.selectionStart === 0 && el.selectionEnd === end;
		allSelected = whole;
		if (!whole && (el.selectionStart !== end || el.selectionEnd !== end)) {
			el.setSelectionRange(end, end);
		}
	}

	function handleKeyDown(event: KeyboardEvent): void {
		if (
			event.key === 'ArrowLeft' ||
			event.key === 'ArrowRight' ||
			event.key === 'ArrowUp' ||
			event.key === 'ArrowDown' ||
			event.key === 'Home' ||
			event.key === 'End'
		) {
			event.preventDefault();
			const el = event.currentTarget as HTMLInputElement;
			const end = el.value.length;
			el.setSelectionRange(end, end);
			allSelected = false;
		}
	}
</script>

<div class="flex w-full flex-col gap-2 {disabled ? 'opacity-55' : ''}">
	{#if label}
		<label for={id} class="w-fit text-sm font-medium text-fg">
			{label}
		</label>
	{/if}

	<div bind:this={rowEl} class="group/otp relative flex w-full items-center gap-1.5 sm:gap-2">
		<input
			bind:this={inputEl}
			{id}
			{name}
			type="text"
			value={cleanValue}
			oninput={handleInput}
			onselect={handleSelect}
			onkeydown={handleKeyDown}
			onfocus={() => (focused = true)}
			onblur={() => {
				focused = false;
				allSelected = false;
			}}
			{disabled}
			inputmode="text"
			autocomplete="one-time-code"
			spellcheck={false}
			autocapitalize={uppercase ? 'characters' : 'off'}
			autocorrect="off"
			aria-label={ariaLabel}
			aria-invalid={invalid || undefined}
			class="absolute inset-0 z-10 size-full cursor-text appearance-none border-0 bg-transparent text-base text-transparent caret-transparent opacity-0 outline-none disabled:cursor-not-allowed"
		/>

		{#each Array.from({ length }, (_, i) => i) as i (i)}
			{@const ch = chars[i]}
			{@const isActive = i === activeIndex}
			<div
				aria-hidden="true"
				class="mono relative flex h-11 flex-1 items-center justify-center rounded-lg border-[1.5px] text-base font-semibold text-fg tabular-nums shadow-sm transition-[border-color,box-shadow,background-color] duration-150 sm:h-12 sm:text-lg dark:shadow-[inset_0_1px_0_rgb(255_255_255/0.12),0_2px_8px_rgb(0_0_0/0.45)] {allSelected &&
				ch
					? 'bg-link/20'
					: 'bg-white dark:bg-zinc-800/85'} {invalid
					? 'border-danger'
					: isActive
						? 'border-link'
						: ch
							? 'border-zinc-600 dark:border-zinc-300'
							: 'border-zinc-400/90 group-hover/otp:border-zinc-600 dark:border-zinc-500/85 dark:group-hover/otp:border-zinc-300'} {isActive
					? invalid
						? 'ring-[3px] ring-danger/35'
						: 'ring-[3px] ring-link/40'
					: ''}"
			>
				{#if ch != null}
					{#key `${i}-${ch}`}
						<span class="otp-char absolute inset-0 flex items-center justify-center">
							{ch}
						</span>
					{/key}
				{/if}

				{#if isActive && ch == null}
					<span class="otp-caret h-5 w-[1.5px] rounded-full bg-fg"></span>
				{/if}
			</div>

			{#if breakAfter.has(i)}
				<span
					aria-hidden="true"
					class="mx-0.5 h-[2.5px] w-2.5 shrink-0 rounded-full bg-fg-2 sm:w-3"
				></span>
			{/if}
		{/each}
	</div>
</div>

<style>
	.otp-char {
		animation: otp-drop 210ms cubic-bezier(0.22, 1.35, 0.36, 1) both;
	}

	.otp-caret {
		animation: otp-blink 1.1s linear infinite;
	}

	@keyframes otp-drop {
		from {
			opacity: 0;
			transform: translateY(-7px);
		}
		to {
			opacity: 1;
			transform: translateY(0);
		}
	}

	@keyframes otp-blink {
		0%,
		45% {
			opacity: 1;
		}
		55%,
		95% {
			opacity: 0;
		}
		100% {
			opacity: 1;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.otp-char {
			animation: none;
		}
		.otp-caret {
			animation: none;
		}
	}
</style>
