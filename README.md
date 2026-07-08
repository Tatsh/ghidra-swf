# ghidra-swf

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

## Requirements

- Ghidra 12.1.2+

## Building

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
./gradlew buildExtension
```

The extension archive is written to `dist/`.

## Installing

1. In Ghidra: **File → Install Extensions → +** and select the zip from `dist/`, or copy it into
   `<GHIDRA_INSTALL_DIR>/Extensions/Ghidra/`.
2. Restart Ghidra.
3. Import a `.swf`. The SWF loader is selected automatically; accept the suggested language (AVM2
   or AVM1) and run auto-analysis.

## Decompiling to ActionScript

Everything below is built in — no JPEXS FFDec or other external tool is needed. (JPEXS was used
only as a format reference during development.)

- **ActionScript panel** — enable the *SWF ActionScript decompiler view* plugin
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

## Notes on the AVM2 SLEIGH design

SLEIGH cannot recombine the 7-bit groups of a LEB128 `u30` operand into its full value (its size
checker rejects reading a recursive sub-operand in arithmetic). The processor therefore uses a
right-recursive subtable to get each instruction's **length** exactly right, and the ABC analyzer
supplies the authoritative decoded operand values and constant-pool name resolution. This keeps
disassembly boundaries correct while still surfacing real names in the listing. Ghidra's built-in
decompiler is a C/p-code decompiler and does not emit ActionScript — the ActionScript panel (backed
by the decompiler) is the ActionScript view.
