# selector-keccak

A small command-line utility that derives Ethereum 4-byte function selectors from human-readable signatures. Hashing runs locally through a Keccak-256 implementation contained in this crate, so the binary needs neither network access nor third-party dependencies.

## Quick start

```
$ cargo run --quiet -- transfer(address,uint256)
0xa9059cbb  transfer(address,uint256)
```

Signatures may also arrive on standard input, one per line:

```
$ printf 'balanceOf(address)\napprove(address,uint256)\n' | cargo run --quiet --
0x70a08231  balanceOf(address)
0x095ea7b3  approve(address,uint256)
```

## How it works

The selector is the first four bytes of `keccak256(signature)`. The signature is compacted by removing all whitespace, then validated: it must carry a non-empty name of ASCII alphanumerics or underscores and must end with a closing parenthesis.

`src/keccak.rs` implements the Keccak-f[1600] permutation with the original `0x01` padding, the variant Ethereum uses. This differs from standardised SHA3-256, whose padding byte is `0x06`.

## Input handling

Every source is wrapped in a `BufReader`, so long signature lists are consumed in fixed-size chunks instead of one raw read at a time.

| Source | Selection |
| --- | --- |
| positional arguments | one signature per argument |
| `--from <path>` | newline-delimited file |
| `-` or no arguments | standard input |

Blank lines and lines beginning with `#` are skipped, which keeps comment blocks in signature files harmless.

## Output format

Each valid line prints the lowercase `0x`-prefixed selector, two spaces, and the normalized signature. Invalid signatures produce a diagnostic on standard error and set the exit status to `1`; a clean run exits `0`.

## Project layout

```
src/keccak.rs       Keccak-f[1600] permutation and sponge
src/selector.rs     normalization, derivation, hex formatting
src/main.rs         argument parsing and buffered input loop
```

## Development and tests

```
cargo test
cargo clippy --all-targets
```

The suite pins several well-known selectors and the Keccak-256 digests of the empty string and `abc`, so a regression in the permutation fails immediately.

## Limitations

Tuple and array types pass through verbatim; no canonicalisation of type aliases is attempted. The tool is a hashing aid, not a full ABI parser.
