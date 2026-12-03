/**
 * Dates, times, numbers, sizes, rates and money people read are written by
 * one module, src/lib/i18n/format.ts (STANDARD.md section 9 of the formats
 * notes): it knows the reader's Formats, Clock and time zone. Everywhere
 * else in src/ this rule reports what bypasses it:
 *
 *   - toLocaleString, toLocaleDateString, toLocaleTimeString: the browser's
 *     or the console language's format, not the reader's
 *   - new Intl.X(...) and any call on Intl (Intl.supportedValuesOf,
 *     Intl.DateTimeFormat.supportedLocalesOf): Intl lives in format.ts
 *   - x.toFixed(n): makes text in no locale ("12.50" for a German reader).
 *     A rounding kept as a number, Number(x.toFixed(n)) or
 *     parseFloat(x.toFixed(n)), is allowed; Math.round is better
 *   - new Date(text): a browser reads zone-less text as local time. A time
 *     from the API goes through parseDate. Reported when the argument is
 *     text: a string, a template or a string sum, and, where the file has
 *     type information (.svelte, .svelte.ts), anything typed string, any
 *     or unknown. Numbers and Dates stay allowed
 *   - x.toISOString().slice(0, 10) (or substring, substr, split('T')): the
 *     UTC day, not the reader's. Use dayKey
 *
 * Files allowed by name, each with its reason, are in ALLOWED. Tests and
 * e2e are not linted by it.
 */
import type { Rule } from 'eslint';
import type * as ESTree from 'estree';

/** Files that may format on their own, by path ending, with the reason */
export const ALLOWED: Record<string, string> = {
	'src/lib/i18n/format.ts': 'the one module',
	'src/lib/remote/recording/watermark.ts':
		'the recording watermark has a fixed format on purpose (UTC, ISO), the same for every viewer',
	'src/lib/remote/client/mock-desktops.ts':
		'the mock desktops draw a pretend operating system clock, not console text'
};

const LOCALE_METHODS = new Set(['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString']);
const SLICES = new Set(['slice', 'substring', 'substr']);
const NUMBER_PARSERS = new Set(['Number', 'parseFloat']);

type Node = ESTree.Node & { parent?: Node };

function propertyName(node: ESTree.Node): string | undefined {
	if (node.type !== 'MemberExpression' || node.computed) return undefined;
	return node.property.type === 'Identifier' ? node.property.name : undefined;
}

/** The leftmost object of a member chain: Intl for Intl.DateTimeFormat.supportedLocalesOf */
function rootOf(node: ESTree.Node): ESTree.Node {
	let n: ESTree.Node = node;
	while (n.type === 'MemberExpression') n = n.object;
	return n;
}

const isIntl = (node: ESTree.Node) => {
	const root = rootOf(node);
	return node.type === 'MemberExpression' && root.type === 'Identifier' && root.name === 'Intl';
};

/** A call of x.toISOString() */
function isISOString(node: ESTree.Node): boolean {
	return node.type === 'CallExpression' && propertyName(node.callee) === 'toISOString';
}

/** Text without type information: a string or template, or a sum with one */
function isTextSyntax(node: ESTree.Node): boolean {
	if (node.type === 'Literal') return typeof node.value === 'string';
	if (node.type === 'TemplateLiteral') return true;
	if (node.type === 'BinaryExpression' && node.operator === '+') {
		return isTextSyntax(node.left as ESTree.Node) || isTextSyntax(node.right);
	}
	if (node.type === 'CallExpression' && node.callee.type === 'Identifier' && node.callee.name === 'String')
		return true;
	return false;
}

interface TypeChecker {
	getTypeAtLocation(node: unknown): { flags: number; isUnion(): boolean; types?: { flags: number }[] };
}

// ts.TypeFlags: Any 1, Unknown 2, String 4, StringLiteral 128, TemplateLiteral 134217728
const TEXT_FLAGS = 1 | 2 | 4 | 128 | 134217728;

const rule: Rule.RuleModule = {
	meta: {
		type: 'problem',
		docs: {
			description: 'Format dates, times, numbers and sizes for people only through src/lib/i18n/format.ts'
		},
		schema: [],
		messages: {
			locale:
				'{{name}}() formats in the browser’s or the console language’s format. Use formatDate, formatDateTime, formatTime or formatNumber from #lib/i18n/format.ts.',
			intl: 'Intl is used only in #lib/i18n/format.ts, which knows the reader’s Formats, Clock and time zone. Use or add a function there.',
			toFixed:
				'toFixed() writes the number for no locale. Use formatNumber (or formatPercent, formatBytes) from #lib/i18n/format.ts; for a rounded number, Math.round.',
			dateText:
				'new Date(text) reads text without a zone as local time. Use parseDate from #lib/i18n/format.ts.',
			utcDay:
				'toISOString() cut to the date is the UTC day, not the reader’s. Use dayKey from #lib/i18n/format.ts.'
		}
	},
	create(context) {
		const file = context.filename.replace(/\\/g, '/');
		if (Object.keys(ALLOWED).some((p) => file.endsWith(p))) return {};
		const services = (context.sourceCode.parserServices ?? {}) as {
			program?: { getTypeChecker(): TypeChecker };
			esTreeNodeToTSNodeMap?: { get(n: unknown): unknown };
		};
		const checker = services.program?.getTypeChecker();

		function isText(node: ESTree.Node): boolean {
			if (isTextSyntax(node)) return true;
			if (!checker || !services.esTreeNodeToTSNodeMap) return false;
			try {
				const type = checker.getTypeAtLocation(services.esTreeNodeToTSNodeMap.get(node));
				const parts = type.isUnion() ? (type.types ?? []) : [type];
				return parts.some((p) => (p.flags & TEXT_FLAGS) !== 0);
			} catch {
				return false;
			}
		}

		return {
			CallExpression(node) {
				const callee = node.callee as ESTree.Node;
				const name = propertyName(callee);
				if (name && LOCALE_METHODS.has(name)) {
					context.report({ node, messageId: 'locale', data: { name } });
					return;
				}
				if (isIntl(callee)) {
					context.report({ node, messageId: 'intl' });
					return;
				}
				if (name === 'toFixed') {
					const parent = (node as Node).parent;
					const kept =
						parent?.type === 'CallExpression' &&
						parent.callee.type === 'Identifier' &&
						NUMBER_PARSERS.has(parent.callee.name);
					const unaryPlus = parent?.type === 'UnaryExpression' && parent.operator === '+';
					if (!kept && !unaryPlus) context.report({ node, messageId: 'toFixed' });
					return;
				}
				if (name && callee.type === 'MemberExpression' && isISOString(callee.object)) {
					const [first, second] = node.arguments;
					const cut =
						(SLICES.has(name) &&
							first?.type === 'Literal' &&
							first.value === 0 &&
							second?.type === 'Literal' &&
							second.value === 10) ||
						(name === 'split' && first?.type === 'Literal' && first.value === 'T');
					if (cut) context.report({ node, messageId: 'utcDay' });
				}
			},
			NewExpression(node) {
				const callee = node.callee as ESTree.Node;
				if (isIntl(callee)) {
					context.report({ node, messageId: 'intl' });
					return;
				}
				if (callee.type === 'Identifier' && callee.name === 'Date' && node.arguments.length === 1) {
					const arg = node.arguments[0] as ESTree.Node;
					if (arg.type !== 'SpreadElement' && isText(arg)) context.report({ node, messageId: 'dateText' });
				}
			}
		};
	}
};

export default rule;
