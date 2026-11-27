# ghidra-swf

<!-- WISWA-GENERATED-README:START -->

[![GitHub tag (with filter)](https://img.shields.io/github/v/tag/Tatsh/ghidra-swf)](https://github.com/Tatsh/ghidra-swf/tags)
[![License](https://img.shields.io/github/license/Tatsh/ghidra-swf)](https://github.com/Tatsh/ghidra-swf/blob/master/LICENSE.txt)
[![GitHub commits since latest release (by SemVer including pre-releases)](https://img.shields.io/github/commits-since/Tatsh/ghidra-swf/v0.0.0/master)](https://github.com/Tatsh/ghidra-swf/compare/v0.0.0...master)
[![Dependabot](https://img.shields.io/badge/Dependabot-enabled-blue?logo=dependabot)](https://github.com/dependabot)
[![Stargazers](https://img.shields.io/github/stars/Tatsh/ghidra-swf?logo=github&style=flat)](https://github.com/Tatsh/ghidra-swf/stargazers)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/Tatsh/ghidra-swf/master.svg)](https://results.pre-commit.ci/latest/github/Tatsh/ghidra-swf/master)
[![Prettier](https://img.shields.io/badge/Prettier-black?logo=prettier)](https://prettier.io/)
[![Tests](https://github.com/Tatsh/mpv-netrc/actions/workflows/tests.yml/badge.svg)](https://github.com/Tatsh/mpv-netrc/actions/workflows/tests.yml)
[![Coverage Status](https://coveralls.io/repos/github/Tatsh/mpv-netrc/badge.svg?branch=master)](https://coveralls.io/github/Tatsh/mpv-netrc?branch=master)

[![@Tatsh](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpublic.api.bsky.app%2Fxrpc%2Fapp.bsky.actor.getProfile%2F%3Factor=did%3Aplc%3Auq42idtvuccnmtl57nsucz72&query=%24.followersCount&label=Follow+%40Tatsh&logo=bluesky&style=social)](https://bsky.app/profile/Tatsh.bsky.social)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Tatsh-black?logo=buymeacoffee)](https://buymeacoffee.com/Tatsh)
[![Libera.Chat](https://img.shields.io/badge/Libera.Chat-Tatsh-black?logo=liberadotchat)](irc://irc.libera.chat/Tatsh)
[![Mastodon Follow](https://img.shields.io/mastodon/follow/109370961877277568?domain=hostux.social&style=social)](https://hostux.social/@Tatsh)
[![Patreon](https://img.shields.io/badge/Patreon-Tatsh2-F96854?logo=patreon)](https://www.patreon.com/Tatsh2)

<!-- WISWA-GENERATED-README:STOP -->

A Ghidra extension for reverse-engineering Adobe **SWF** (Shockwave Flash) files: a loader, full
tag parsing, disassembly of both ActionScript virtual machines — **AVM1** (SWF actions) and
**AVM2** (ABC / ActionScript 3 byte code) — and a self-contained decompiler that reconstructs
idiomatic ActionScript.

## Features

- **Loader** — detects `FWS` (uncompressed), `CWS` (zlib) and `ZWS` (LZMA) SWFs, transparently
  decrypts HARMAN-encrypted SWFs (`cWS`/`zWS`/`fWS`), decompresses the body to a flat image whose
  addresses equal SWF file offsets, and maps it as a single `swf` memory block. The movie header
  and every tag (including tags nested in `DefineSprite`) are labelled and commented. The loader
  picks the AVM2 processor when the movie contains `DoABC`/`DoABC2`, otherwise AVM1.
- **AVM2 processor** (`AVM2:LE:32`) — a SLEIGH disassembler for the full ABC opcode set with a
  modelled value stack, real p-code for arithmetic / branches / stack ops, and CALLOTHER black
  boxes for the ActionScript-object operations. LEB128 (`u30`) operands are length-decoded
  correctly; debug opcodes emit no p-code so the listing stays readable.
- **AVM1 processor** (`AVM1:LE:32`) — a SLEIGH disassembler for the SWF action set, with fully
  modelled control flow (`Jump`/`If`) and variable-payload actions (`Push`, `ConstantPool`,
  `DefineFunction`, …).
- **ABC parser + analyzer** — parses the constant pool (including the HARMAN/AIR float pool),
  methods, classes, instances, scripts and method bodies, then creates a Ghidra function at each
  method body with its fully-qualified ActionScript name (e.g. `com.example.Foo::bar`), signature
  and frame sizes. Adds EOL comments resolving each LEB128 operand to its exact constant-pool
  value/name, and wires `lookupswitch` case targets as references.
- **AVM1 analyzer** — walks `DoAction`/`DoInitAction`, disassembles each action, lays out
  variable payloads as data and repairs fall-through.
- **ActionScript decompiler (AVM2 and AVM1)** — reconstructs packages, classes,
  `extends`/`implements`, typed fields, method signatures and method bodies directly from the byte
  code via operand-stack simulation. Control flow is structured into `if` / `if`-`else` / `for` /
  `while` / `do`-`while` / `switch` and `try`/`catch`/`finally`, with a labelled-`goto` fallback
  for irreducible shapes. Emits `import` declarations for referenced classes and uses short names.
  AVM1 register operands are resolved to `this` / `_root` / parameter names.
- **Resource extraction** — a docked **SWF Resources** panel lists embedded sounds, images, and
  binary data with address, name, type, and size, and exports them as repaired, self-contained
  files: MP3 (with the `SeekSamples` prefix stripped, or stream blocks concatenated), WAV (PCM),
  PNG (lossless bitmaps rebuilt), JPEG (the shared `JPEGTables` merged), and magic-sniffed binary.
  Export selected items or all at once.

## Requirements

- Ghidra 12.1.2+

## Building

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
./gradlew buildExtension
```

The extension archive is written to `dist/`.

## Development

- **Tests** — unit tests live under `src/test/java` (JUnit 4) and cover the pure parsing,
  decoding, control-flow-structuring and decompiler-helper logic with synthetic inputs (no Ghidra
  runtime or sample files needed). Run them with `./gradlew test` (fetches JUnit from Maven Central
  the first time; the extension itself has no external runtime dependencies).
- **Formatting** — Java uses 4-space indentation, no tabs, and 100-column lines. `.editorconfig`
  captures this for any editor; `config/eclipse-formatter.xml` is an Eclipse JDT profile for the
  Eclipse IDE, the VS Code Java extension, or [Spotless](https://github.com/diffplug/spotless).
  Spotless is wired in behind the `enableSpotless` project property so `buildExtension` stays fully
  offline-capable by default; run `./gradlew -PenableSpotless spotlessApply` to format (or
  `spotlessCheck` to verify). The wiring lives in `gradle/spotless.gradle`.

## Installing

1. In Ghidra: **File → Install Extensions → +** and select the zip from `dist/`, or copy it into
   `<GHIDRA_INSTALL_DIR>/Extensions/Ghidra/`.
2. Restart Ghidra.
3. Import a `.swf`. The SWF loader is selected automatically; accept the suggested language (AVM2
   or AVM1) and run auto-analysis.

## Decompiling to ActionScript

Everything below is built in — no JPEXS FFDec or other external tool is needed. (JPEXS was used
only as a format reference during development.)

- **ActionScript panel** — enable the _SWF ActionScript decompiler view_ plugin
  (**File → Configure**, under the "SWF" package / Miscellaneous category). A docked
  **ActionScript** window shows the reconstructed source for the class/script under the cursor,
  with:
  - syntax highlighting (keywords, types, strings, comments) using the decompiler theme colours;
  - two-way sync with the Listing/decompiler — moving the cursor there highlights and scrolls to
    the matching line here; moving the caret here (arrow keys or click) navigates the Listing;
  - **Copy** and **Export ActionScript** toolbar buttons
- **Inline (automatic)** — after analysis, each method's (AVM2) or action script's (AVM1)
  decompiled source is also attached as a plate comment on its function.
- **Export to files** — **Tools → SWF → Decompile ActionScript** writes one `.as` file per class
  (AVM2) / action script (AVM1).
- **Ghidra decompiler** — Ghidra's own decompiler runs on the SLEIGH p-code and yields C-like
  pseudocode; useful for low-level data-flow.

## Extracting resources

Enable the _SWF resources view_ plugin (**File → Configure**, under the "SWF" package). The docked
**SWF Resources** window lists every embedded sound, image, and binary-data asset with its address,
name, type, and size. Double-click a row to jump to the defining tag in the Listing. The toolbar
has **Export Selected** and **Export All** buttons that write repaired, self-contained files to a
folder you choose:

- **Sounds** — MP3 (the `SeekSamples` prefix is stripped, and streaming sound is reassembled from
  its blocks), WAV (uncompressed PCM). ADPCM, Nellymoser, and Speex are exported as raw data.
- **Images** — PNG (lossless bitmaps are zlib-inflated and rebuilt), JPEG (the shared `JPEGTables`
  are merged and the erroneous marker removed). PNG or GIF stored in a `DefineBits*` tag is
  detected by its magic bytes.
- **Binary** — `DefineBinaryData` is written with an extension sniffed from its magic bytes (a
  nested `.swf`, `.png`, and so on).

## Notes on the AVM2 SLEIGH design

SLEIGH cannot recombine the 7-bit groups of a LEB128 `u30` operand into its full value (its size
checker rejects reading a recursive sub-operand in arithmetic). The processor therefore uses a
right-recursive subtable to get each instruction's **length** exactly right, and the ABC analyzer
supplies the authoritative decoded operand values and constant-pool name resolution. This keeps
disassembly boundaries correct while still surfacing real names in the listing. Ghidra's built-in
decompiler is a C/p-code decompiler and does not emit ActionScript — the ActionScript panel (backed
by the decompiler) is the ActionScript view.
