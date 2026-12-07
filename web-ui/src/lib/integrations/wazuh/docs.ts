/** A section of the Wazuh docs page, in German for a German console and in English otherwise */
export function wazuhDocsHref(section: string, lang: string): string {
	return `https://docs.neode.sk${lang === 'de' ? '/de' : ''}/operations/wazuh/#${section}`;
}
