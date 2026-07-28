<!-- markdownlint-configure-file {"MD024": { "siblings_only": true } } -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.1/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [unreleased]

### Added

- SWF resource extraction:
  - A docked **SWF Resources** panel (the _SWF resources view_ plugin) that lists embedded sounds,
    images, and binary-data assets with their address, name, type, and size. Double-click a row to
    jump to the defining tag.
  - **Export Selected** and **Export All** toolbar buttons that write repaired, self-contained
    files to a chosen folder.
  - Sounds are exported as MP3 (the `SeekSamples` prefix stripped and streaming sound reassembled
    from its blocks) and WAV (uncompressed PCM); ADPCM, Nellymoser, and Speex are exported as raw
    data.
  - Images are exported as PNG (lossless bitmaps zlib-inflated and rebuilt) and JPEG (the shared
    `JPEGTables` merged and the erroneous marker removed); PNG or GIF stored in a `DefineBits*` tag
    is detected by its magic bytes.
  - `DefineBinaryData` is exported with an extension sniffed from its magic bytes.

### Changed

- The loader now lays down data across the whole image so nothing is left undefined: every tag's
  `RECORDHEADER` is typed, labels reflect exported asset names, understood Flash-specific tag
  headers are applied (the movie header `FrameSize`, `FrameRate`, and `FrameCount`), and remaining
  data-tag payloads are filled as byte arrays.
- The AVM1 analyzer now marks the movie execution entry point (the first top-level `DoAction`),
  fills undefined payload bytes, and renames script functions to `SCR_<addr>` with idempotent
  re-analysis.
- The AVM2 analyzer now resolves method functions into class namespaces
  (`com.example.Foo::bar`), records entry-point candidates from the document class and
  `SymbolClass`, and applies an entry point.
- The AS3 decompiler can collect fully-qualified imported class names to populate Ghidra's Imports
  node.

## [0.0.1] - 2026-00-00

First version.

[unreleased]: https://github.com/Tatsh/ghidra-swf/compare/v0.0.0...HEAD
[0.0.1]: https://github.com/Tatsh/ghidra-swf/releases/tag/v0.0.0
