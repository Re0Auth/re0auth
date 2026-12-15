export type LegalHeading = {
	level: 2 | 3;
	text: string;
};

export function extractLegalHeadings(markdown: string): LegalHeading[] {
	const headings: LegalHeading[] = [];

	for (const line of markdown.split(/\r?\n/)) {
		const match = /^(#{2,3})\s+(.+?)\s*$/.exec(line);
		if (!match) continue;

		headings.push({
			level: match[1].length as 2 | 3,
			text: match[2].replace(/\*\*|__|`/g, '').trim()
		});
	}

	return headings;
}
