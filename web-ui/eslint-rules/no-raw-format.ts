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
 *   - a number given as an amount to a text: t('x', { count: list.length })
 *     shows 12345 where the reader writes 12,345 or 12.345. Reported for
 *     the amount names in AMOUNTS given to t, tf and tn when the value is a
 *     number by its syntax (a number, a length, a sum, Math or Number) and,
 *     where the file has type information, anything typed number. Pass
 *     formatNumber(...); tn formats its own count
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

/** Text parameters that hold an amount people read */
export const AMOUNTS = new Set([
	'count',
	'n',
	'total',
	'minutes',
	'hours',
	'days',
	'seconds',
	'left',
	'shown',
	'ready',
	'failed',
	'current',
	'step'
]);

/** The parameters argument of t(key, params), tf(key, fallback, params) and tn(one, other, count, params) */
const PARAMS_AT: Partial<Record<string, number>> = { t: 1, tf: 2, tn: 3 };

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
// ts.TypeFlags: Number 8, NumberLiteral 256
const NUMBER_FLAGS = 8 | 256;
const ARITHMETIC = new Set(['-', '*', '/', '%', '**']);

/** A number by its syntax alone */
function isNumberSyntax(node: ESTree.Node): boolean {
	switch (node.type) {
		case 'Literal':
			return typeof node.value === 'number';
		case 'UnaryExpression':
			return (node.operator === '-' || node.operator === '+') && isNumberSyntax(node.argument);
		case 'MemberExpression':
			return propertyName(node) === 'length';
		case 'ChainExpression':
			return isNumberSyntax(node.expression);
		case 'BinaryExpression':
			if (ARITHMETIC.has(node.operator)) return true;
			return (
				node.operator === '+' &&
				!isTextSyntax(node) &&
				(isNumberSyntax(node.left as ESTree.Node) || isNumberSyntax(node.right))
			);
		case 'LogicalExpression':
			return isNumberSyntax(node.left) && isNumberSyntax(node.right);
		case 'ConditionalExpression':
			return isNumberSyntax(node.consequent) || isNumberSyntax(node.alternate);
		case 'CallExpression': {
			const callee = node.callee as ESTree.Node;
			if (callee.type === 'Identifier') return ['Number', 'parseInt', 'parseFloat'].includes(callee.name);
			return (
				callee.type === 'MemberExpression' &&
				rootOf(callee).type === 'Identifier' &&
				(rootOf(callee) as ESTree.Identifier).name === 'Math'
			);
		}
		default:
			return false;
	}
}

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
				'toISOString() cut to the date is the UTC day, not the reader’s. Use dayKey from #lib/i18n/format.ts.',
			rawAmount:
				'{{name}} goes into the text as a plain number. Pass formatNumber({{name}}) from #lib/i18n/format.ts, so the reader’s Formats write it.'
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

		function isNumber(node: ESTree.Node): boolean {
			if (isNumberSyntax(node)) return true;
			if (isTextSyntax(node) || node.type === 'CallExpression' || !checker || !services.esTreeNodeToTSNodeMap)
				return false;
			try {
				const type = checker.getTypeAtLocation(services.esTreeNodeToTSNodeMap.get(node));
				const parts = type.isUnion() ? (type.types ?? []) : [type];
				return (
					parts.some((p) => (p.flags & NUMBER_FLAGS) !== 0) &&
					!parts.some((p) => (p.flags & TEXT_FLAGS) !== 0)
				);
			} catch {
				return false;
			}
		}

		/** Amounts in the parameters of t, tf and tn that are plain numbers */
		function checkAmounts(node: ESTree.CallExpression) {
			const callee = node.callee as ESTree.Node;
			const at = callee.type === 'Identifier' ? PARAMS_AT[callee.name] : undefined;
			if (at === undefined) return;
			const params = node.arguments[at];
			if (params?.type !== 'ObjectExpression') return;
			for (const prop of params.properties) {
				if (prop.type !== 'Property' || prop.computed) continue;
				const key =
					prop.key.type === 'Identifier'
						? prop.key.name
						: prop.key.type === 'Literal'
							? String(prop.key.value)
							: '';
				if (AMOUNTS.has(key) && isNumber(prop.value as ESTree.Node))
					context.report({ node: prop, messageId: 'rawAmount', data: { name: key } });
			}
		}

		return {
			CallExpression(node) {
				checkAmounts(node);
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
