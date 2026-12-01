#!/usr/bin/env node
/**
 * The audit chain verifier, as a command a customer runs on their own machine.
 *
 * The point of shipping this is that our word for the export is worth less
 * than their own arithmetic over it. So: no dependencies, no network, no
 * config, nothing read except the file named on the command line -- everything
 * this process does is auditable by reading two source files.
 *
 * Exit code 0 when the chain verifies, 1 when it does not, 2 when the
 * invocation itself was wrong. A script that only looks at the exit code gets
 * the right answer; a person reading the output gets the first break with its
 * seq, its event id and what is actually wrong with it, because "verification
 * failed" without a location is not actionable.
 */
import { readFileSync } from 'node:fs';
import process from 'node:process';
import { verifyChain, type Break, type ChainRecord, type VerifyResult } from './verify.ts';

const USAGE = `infocluster audit chain verifier (formats v1 and v2)

  node audit/src/cli.ts <export.jsonl> [--head <hex64>] [--json]
  cat export.jsonl | node audit/src/cli.ts - --head <hex64>

  <export.jsonl>   One JSON record per line, as exported. "-" reads stdin.
  --head <hex64>   The head the segment must end at. Supply it whenever you
                   have it from somewhere other than this file -- without it a
                   pass cannot detect that records were cut off the end.
  --json           Machine-readable result on stdout.
  --no-value-forms Skip v1 value forms; v2 typed evidence is always validated.
  --help           This text.

Exit 0 if the chain verifies, 1 if it does not, 2 on a bad invocation.
A pass means the records have not been altered since they were written. It
does not mean the recorded events happened -- see audit/README.md.`;

interface Options {
  path: string;
  head: string | undefined;
  json: boolean;
  checkValueForms: boolean;
}

/** A line that was not JSON at all, and so never became a record. */
interface LineError {
  line: number;
  detail: string;
}

function main(argv: string[]): number {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  let options: Options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n\n${USAGE}\n`);
    return 2;
  }

  let text: string;
  try {
    /* fd 0 rather than '/dev/stdin': the latter is not portable and this has
       to run on whatever the customer has. */
    text = options.path === '-' ? readFileSync(0, 'utf8') : readFileSync(options.path, 'utf8');
  } catch (error) {
    process.stderr.write(`cannot read ${options.path}: ${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }

  const { records, lineErrors } = parseJsonl(text);
  const result = verifyChain(records, {
    ...(options.head === undefined ? {} : { expectedHead: options.head }),
    checkValueForms: options.checkValueForms,
  });

  if (options.json) {
    process.stdout.write(`${JSON.stringify({ ...result, ok: result.ok && lineErrors.length === 0, lineErrors }, null, 2)}\n`);
  } else {
    process.stdout.write(renderHuman(result, lineErrors, options));
  }

  return result.ok && lineErrors.length === 0 ? 0 : 1;
}

function parseArgs(argv: string[]): Options {
  let path: string | undefined;
  let head: string | undefined;
  let json = false;
  let checkValueForms = true;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--no-value-forms') {
      checkValueForms = false;
    } else if (arg === '--head') {
      const next = argv[i + 1];
      if (next === undefined) throw new Error('--head needs a value');
      head = next;
      i++;
    } else if (arg.startsWith('--head=')) {
      head = arg.slice('--head='.length);
    } else if (arg.startsWith('-') && arg !== '-') {
      throw new Error(`unknown option ${arg}`);
    } else if (path === undefined) {
      path = arg;
    } else {
      throw new Error(`unexpected second file argument ${arg}`);
    }
  }

  if (path === undefined) throw new Error('no input file (use "-" for stdin)');
  if (head !== undefined && !/^[0-9a-fA-F]{64}$/.test(head)) {
    /* Caught here rather than reported as a chain break: a mistyped head is
       the operator's error, and letting it through would print "the chain is
       broken" for a chain that is fine. */
    throw new Error(`--head must be 64 hex digits, got ${JSON.stringify(head)}`);
  }

  return { path, head, json, checkValueForms };
}

/**
 * One record per line. Blank lines are skipped -- a trailing newline is normal
 * and is not a finding. A line that is not JSON is reported and the rest of the
 * file is still verified, for the same reason the chain walk does not stop at
 * the first break: one corrupt line and a corrupt file want different actions.
 */
function parseJsonl(text: string): { records: ChainRecord[]; lineErrors: LineError[] } {
  const records: ChainRecord[] = [];
  const lineErrors: LineError[] = [];
  const lines = text.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === undefined || line.trim() === '') continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (error) {
      lineErrors.push({ line: i + 1, detail: error instanceof Error ? error.message : String(error) });
      continue;
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      lineErrors.push({ line: i + 1, detail: `expected a JSON object, got ${Array.isArray(parsed) ? 'array' : parsed === null ? 'null' : typeof parsed}` });
      continue;
    }
    /* The cast is the boundary of the type system: everything past here treats
       the object as untrusted and reads it through `unknown`. */
    records.push(parsed as ChainRecord);
  }

  return { records, lineErrors };
}

function renderHuman(result: VerifyResult, lineErrors: LineError[], options: Options): string {
  const out: string[] = [];
  const passed = result.ok && lineErrors.length === 0;

  out.push(passed ? 'PASS - the chain verifies.' : 'FAIL - the chain does not verify.');
  out.push(`  chain_key        ${result.chainKey ?? '(none found)'}`);
  out.push(`  records checked  ${result.recordsChecked}`);
  out.push(`  head             ${result.head ?? '(none)'}`);
  out.push(
    `  expected head    ${options.head === undefined ? '(not given - truncation at the end of this segment cannot be detected)' : options.head.toLowerCase()}`,
  );

  const first = lineErrors[0];
  if (first !== undefined) {
    out.push('');
    out.push(`  ${lineErrors.length} line${lineErrors.length === 1 ? '' : 's'} could not be parsed as JSON.`);
    out.push(`  first: line ${first.line}: ${first.detail}`);
  }

  const firstBreak = result.breaks[0];
  if (firstBreak !== undefined) {
    out.push('');
    out.push(`  ${result.breaks.length} break${result.breaks.length === 1 ? '' : 's'}${countsOf(result.breaks)}`);
    out.push('');
    out.push('  first break');
    out.push(`    seq        ${firstBreak.seq < 0 ? '(unreadable)' : firstBreak.seq}`);
    out.push(`    event_id   ${firstBreak.eventId === '' ? '(unreadable)' : firstBreak.eventId}`);
    out.push(`    reason     ${firstBreak.reason}`);
    out.push(`    detail     ${firstBreak.detail}`);
    if (result.breaks.length > 1) {
      out.push('');
      out.push('  the rest, in seq order');
      for (const rest of result.breaks.slice(1, 21)) {
        out.push(`    seq ${rest.seq < 0 ? '?' : rest.seq}  ${rest.reason}  ${rest.detail}`);
      }
      if (result.breaks.length > 21) out.push(`    ... ${result.breaks.length - 21} more (use --json for all)`);
    }
  }

  out.push('');
  out.push(
    passed
      ? '  This proves the records were not altered after they were written. It does'
      : '  A single break is enough to make the export untrustworthy as a whole; the',
  );
  out.push(
    passed
      ? '  not prove the events happened. See audit/README.md.'
      : '  first break above is where to look. See audit/README.md.',
  );

  return `${out.join('\n')}\n`;
}

/** " (hash-mismatch 1, broken-link 2)" -- which kind, since the kinds mean different things. */
function countsOf(breaks: Break[]): string {
  const counts = new Map<string, number>();
  for (const item of breaks) counts.set(item.reason, (counts.get(item.reason) ?? 0) + 1);
  const parts = [...counts.entries()].map(([reason, n]) => `${reason} ${n}`);
  return parts.length === 0 ? '' : ` (${parts.join(', ')})`;
}

process.exitCode = main(process.argv.slice(2));
