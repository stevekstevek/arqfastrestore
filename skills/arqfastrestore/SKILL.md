---
name: arqfastrestore
description: Restore files from Arq 5 and Arq 7 backups with the arqfastrestore CLI. Use to list backup records, find a file across all snapshots (scan to CSV), restore a selection from a scan CSV, or restore a whole backup, without the Arq app. Handles encrypted backups on a local disk, USB or mount.
---

# arqfastrestore

Rust CLI that reads Arq 5 and Arq 7 backup folders directly (AES-CBC, LZ4/zlib/zstd) and restores in parallel, reading each pack file about once. Full usage and flags: `README.md` in the repo. Build with `cargo build --release`; the binary is `target/release/arqfastrestore`.

## Rules

- Restore into a scratch destination that is not the backup volume. `--dest` must be a directory you are happy to fill; never point it at the live source.
- Passwords: use `--password-file <file>` (one per line) or the `ARQ_PASSWORD` environment variable. Never put a password on the command line, in a commit or in your output. `--password` and `--password-file` are mutually exclusive.
- Put `--cache-path` (a `trees.redb` file, for `restore`) on local storage, not on the backup volume. Default is `~/.cache/arqfastrestore/`. Use `--no-cache` if the cache looks stale.
- Try `--dry-run` first on `restore` and `restore-from-csv`: it resolves everything and writes nothing.
- `--backup-path` is the plan's UUID directory. `scan` also accepts the parent holding several UUID directories and tries each password against each.

## Pick the command

| Need | Command |
|------|---------|
| What backup records exist (Unix timestamps) | `list` |
| Find a file or file type across every snapshot | `scan` then `restore-from-csv` |
| Everything in one snapshot | `restore` |

## Recipes

```bash
# 1. Records and their timestamps
arqfastrestore list --backup-path /path/to/plan-uuid --password-file /path/to/pw

# 2. Find files across all snapshots, review, then restore the chosen versions
arqfastrestore scan --backup-path /path/to/backups/ --password-file /path/to/pw \
  --filter "*.pdf,*.jpg" > scan.csv
# Set action=restore on the rows to keep (path_count > 1 means several versions: pick one),
# then:
arqfastrestore restore-from-csv --csv scan.csv --backup-path /path/to/backups/ \
  --password-file /path/to/pw --dest /scratch/out --dry-run

# 3. A whole snapshot
arqfastrestore restore --backup-path /path/to/plan-uuid --password-file /path/to/pw \
  --dest /scratch/restore [--timestamp <unix>] [--pack-concurrency N] --dry-run
```

The scan CSV has one row per unique `(path, blob_sha)`; `restore-from-csv` matches on that pair, so an older version is restored as selected.

## Tuning

- `--pack-concurrency 1` (default) for spinning disks, USB and SMB: sequential reads, about 1x read amplification. 4 to 8 for SSDs or fast network storage.
- The first scan or restore parses every tree blob and fills the cache; later runs on the same backup are much faster.
- Lower `--threads` when restoring to a slow disk.

## Troubleshooting

- "No matching password" or directories skipped in `scan`: wrong password for that UUID directory; supply all candidates in the password file.
- Arq 5 history: `scan` follows the full commit chain, so it finds files deleted from newer snapshots.
- Stale or corrupt cache: delete the `trees.redb` or pass `--no-cache`.
