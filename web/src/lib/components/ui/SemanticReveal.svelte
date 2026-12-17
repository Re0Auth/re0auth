<script lang="ts">
	import { currentLocale } from '#lib/i18n.ts';

	export interface TextPart {
		text: string;
		class?: string;
	}

	interface RenderToken {
		text: string;
		isSpace: boolean;
		class?: string;
		index: number;
	}

	let {
		text = '',
		parts,
		active = true,
		granularity = 'word',
		delay = 0,
		step = 34,
		duration = 560,
		class: className = ''
	}: {
		text?: string;
		parts?: TextPart[];
		active?: boolean;
		/**
		 * 'word': semantic words in zh-CN (via Intl.Segmenter) and words in English.
		 * 'char': single characters in zh-CN, words in English (EN is always word-based).
		 */
		granularity?: 'word' | 'char';
		delay?: number;
		step?: number;
		duration?: number;
		class?: string;
	} = $props();

	const locale = $derived(currentLocale());

	const PUNCT_ATTACH = /^[，。、；：！？,.!?;:）】》」』”’·-]+$/;

	function splitChunk(raw: string, loc: string, mode: 'word' | 'char'): string[] {
		if (!raw) return [];
		const isZh = loc.startsWith('zh');

		if (isZh && mode === 'char') {
			// Keep ASCII/Latin words intact (e.g. OIDC, Re0Auth) while splitting CJK character-by-character.
			const pieces: string[] = [];
			const re = /(\s+|[A-Za-z0-9_./:-]+|[^\sA-Za-z0-9_./:-])/g;
			let match: RegExpExecArray | null;
			while ((match = re.exec(raw)) !== null) {
				const piece = match[0];
				if (PUNCT_ATTACH.test(piece) && pieces.length > 0 && !/^\s+$/.test(pieces[pieces.length - 1])) {
					pieces[pieces.length - 1] += piece;
				} else {
					pieces.push(piece);
				}
			}
			return pieces;
		}

		// Semantic word segmentation via Intl.Segmenter (works cleanly for both zh-CN and en).
		if (typeof Intl !== 'undefined' && 'Segmenter' in Intl) {
			const SegmenterCtor = Intl.Segmenter;
			const segmenter = new SegmenterCtor(loc, { granularity: 'word' });
			const pieces: string[] = [];
			for (const { segment } of segmenter.segment(raw)) {
				if (
					PUNCT_ATTACH.test(segment) &&
					pieces.length > 0 &&
					!/^\s+$/.test(pieces[pieces.length - 1])
				) {
					pieces[pieces.length - 1] += segment;
				} else {
					pieces.push(segment);
				}
			}
			return pieces;
		}

		// Fallback when Intl.Segmenter is unavailable.
		return raw.split(/(\s+)/).filter(Boolean);
	}

	const accessibleText = $derived(
		(parts && parts.length > 0 ? parts : [{ text }]).map((part) => part.text).join('')
	);

	const tokens = $derived.by<RenderToken[]>(() => {
		const sourceParts: TextPart[] = parts && parts.length > 0 ? parts : [{ text }];
		const out: RenderToken[] = [];
		let animatedIndex = 0;

		for (const part of sourceParts) {
			for (const piece of splitChunk(part.text, locale, granularity)) {
				const isSpace = /^\s+$/.test(piece);
				out.push({
					text: piece,
					isSpace,
					class: part.class,
					index: isSpace ? -1 : animatedIndex++
				});
			}
		}
		return out;
	});
</script>

<span class="sr-root {className}" class:is-active={active}>
	<span class="sr-only">{accessibleText}</span>
	<span aria-hidden="true">
		{#each tokens as tok, i (`${i}-${tok.text}`)}
			{#if tok.isSpace}
				{tok.text}
			{:else}
				<span
					class="sr-token {tok.class ?? ''}"
					style="--sr-delay: {delay + tok.index * step}ms; --sr-dur: {duration}ms;"
				>{tok.text}</span>
			{/if}
		{/each}
	</span>
</span>

<style>
	.sr-token {
		display: inline-block;
		will-change: opacity, transform, filter;
	}

	@media (prefers-reduced-motion: no-preference) {
		.sr-token {
			opacity: 0;
			filter: blur(8px);
			transform: translateY(14px);
			transition:
				opacity var(--sr-dur, 560ms) cubic-bezier(0.22, 1, 0.36, 1) var(--sr-delay, 0ms),
				transform var(--sr-dur, 560ms) cubic-bezier(0.22, 1, 0.36, 1) var(--sr-delay, 0ms),
				filter var(--sr-dur, 560ms) cubic-bezier(0.22, 1, 0.36, 1) var(--sr-delay, 0ms);
		}

		.sr-root.is-active .sr-token {
			opacity: 1;
			filter: blur(0px);
			transform: translateY(0);
		}
	}
</style>
