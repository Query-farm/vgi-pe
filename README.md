<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Static PE/ELF/Mach-O Analysis — Sections, Entropy & Imports in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-pe/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-pe/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-pe/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-pe?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/pe/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-pe</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

Static analysis of executable binaries — **PE, ELF, and Mach-O** — as DuckDB SQL
functions, served by a [VGI](https://query.farm) worker. A defensive
**malware-triage** tool: it parses an untrusted executable image and reports
static signals (format, architecture, entry point, code signing, build
timestamp, sections + per-section entropy, imports, exports, printable strings)
without ever executing the binary.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/pe/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'pe' AS pe (
  TYPE vgi,
  LOCATION 'uvx --from git+https://github.com/Query-farm/vgi-pe@v0.5.0 vgi-pe-worker'
);

-- Browse the worker's analysis catalog before owning a binary.
SELECT name, kind, formats FROM pe.main.analyses ORDER BY kind, name;

-- Detect the executable container format of a sample.
SELECT pe.main.binary_format(
  (
    SELECT content FROM read_blob(
      'https://raw.githubusercontent.com/Query-farm/vgi-pe/v0.4.0/test/sql/data/hello.exe'
    )
  )
);

-- Fingerprint a PE by its import hash for clustering.
SELECT pe.main.imphash(
  (
    SELECT content FROM read_blob(
      'https://raw.githubusercontent.com/Query-farm/vgi-pe/v0.4.0/test/sql/data/hello.exe'
    )
  )
);
```

## Documentation

- **[Orchard: Static PE/ELF/Mach-O Analysis — Sections, Entropy & Imports](https://query.farm/products/orchard/connectors/pe/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/pe/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check      # everything CI runs
make test       # unit tests + SQL E2E
make test-unit  # pytest only
make test-sql   # haybarn-unittest over test/sql/*
make lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
