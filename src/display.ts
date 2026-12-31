// Text that came out of conductor's report (an id, a product name, a path) can
// hold anything. It is stored as it is; these make it safe to show.

const HEAD = 200;
const TAIL = 100;

const placeholder = (c: string) => `{U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}}`;

// One line of output. Every control character (newline, carriage return,
// escape and the C1 range among them), invisible format character (which can
// reorder a line) and line or paragraph separator becomes {U+XXXX}. Text over
// 300 characters is cut in the middle, with the number cut: a gap's reason
// ends with the gate it names, or with what is wrong with the path before it.
export function oneLine(text: string): string {
  const show = (s: string) => s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, placeholder);
  const chars = Array.from(text);
  if (chars.length <= HEAD + TAIL) return show(text);
  return `${show(chars.slice(0, HEAD).join(''))}{${chars.length - HEAD - TAIL} characters cut}${show(chars.slice(-TAIL).join(''))}`;
}

// The same as Markdown text outside a code span, with what could start
// emphasis, code, a link, a bare web address, a tag, an entity, a heading or a
// table cell escaped.
export function markdownText(text: string): string {
  return oneLine(text)
    .replace(/[\\`*_[\]<>|~#&]/g, '\\$&')
    .replace(/:(?=\/\/)/g, '\\:')
    .replace(/\bwww\./gi, (m) => `${m.slice(0, 3)}\\.`);
}

// The same inside a code span, where a backslash escapes nothing but a table's
// pipe and only a backtick can end the span. A backslash already before a pipe
// would pair with the one added here and leave the pipe a live cell delimiter,
// and doubling it would print twice, so it is shown as {U+005C}.
export function markdownCode(text: string): string {
  return oneLine(text)
    .replace(/\\+(?=\|)/g, (run) => placeholder('\\').repeat(run.length))
    .replace(/\|/g, '\\|')
    .replace(/`/g, "'");
}
