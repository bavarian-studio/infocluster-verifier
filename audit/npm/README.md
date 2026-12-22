# infocluster-verifier

Checks that an infocluster audit chain export has not been altered since it was written.

It proves that the records in the file are the ones that were written, in order, with none changed, none removed from the middle, and none cut off the end when `--head` is given. It does not prove that the recorded events happened: the records are only as true as the system that wrote them.

## Use

```
npx --yes infocluster-verifier <export.jsonl> --head <hex64>
cat export.jsonl | npx --yes infocluster-verifier - --head <hex64>
```

- `--head <hex64>` is the head the segment must end at. Give it whenever you have it from somewhere other than the file, because without it a pass cannot detect records cut off the end.
- `--json` prints the result as JSON.
- `--no-value-forms` skips the v1 value-form checks. v2 typed evidence is always validated.
- `--help` prints the usage.

Exit codes: `0` the chain verifies, `1` it does not, `2` the invocation is wrong.

Requires Node.js 22 or newer. It has no dependencies and makes no network requests.

## What the package contains

`dist/cli.js` and `dist/verify.js` are compiled from the TypeScript sources `audit/src/cli.ts` and `audit/src/verify.ts` in the public repository, which is where the sources and their review are. The package carries compiled JavaScript because Node.js refuses to run TypeScript files inside `node_modules`. The public repository's CI builds the package from those sources, packs it, and checks that the packed command gives the same output and exit codes as the sources on a frozen test chain.

The format, what a pass means and what it does not mean are described in `audit/README.md` in the public repository.
