# boot2symvers

Extract `Module.symvers` from a Linux kernel binary. Covers the export layouts
of kernel 4.x to 7.x.

Useful for building out-of-tree modules for a `CONFIG_MODVERSIONS` kernel when
the vendor ships the binary but not the matching `Module.symvers`.

## Requirements

- Python 3.9 or newer, standard library only
- `zstd` or `lzop`, only for zstd- or lzo-compressed input

## Usage

    python3 boot2symvers.py [options] <input>...

## Inputs

| Input | What is read |
|---|---|
| `Image`, `zImage`, `bzImage`, `vmlinux` | Kernel |
| `boot.img` (v0-v4) | Kernel, plus ramdisk modules if present |
| `vendor_boot.img` | Ramdisk modules only |
| `init_boot.img` | Ramdisk modules only |

`vendor_boot` and `init_boot` contain no kernel. Given together with one, their
modules verify the CRCs. Given alone, they produce `Module.symvers.PARTIAL`:

- only symbols that those modules export or import are listed
- imported symbols are attributed to `vmlinux` as `EXPORT_SYMBOL`, because
  importers do not record the owner or export type

On GKI devices `init_boot` usually has no modules at all.

Extract:

    python3 boot2symvers.py boot.img -o Module.symvers

Extract and verify against the device's own modules (recommended):

    python3 boot2symvers.py boot.img vendor_boot.img
    python3 boot2symvers.py boot.img --ko ko_folder/

## Options

| Option | Description |
|---|---|
| `-o`, `--out FILE` | Output file (default: `Module.symvers`) |
| `--ko PATH` | `.ko`, directory or Android image to verify against; repeatable |
| `--add-module-exports` | Also write symbols exported by modules |
| `--compare FILE` | Compare CRCs with a reference `Module.symvers` |
| `--dump DIR` | Save the unpacked `Image` and `kernel.config`, if embedded |
| `--json` | Print the report as JSON |
| `--no-namespace` | Force 4 columns (automatic for kernels < 5.4) |
| `--no-kallsyms` | Skip kallsyms and scan the whole image |
| `--base ADDR` | Image base address, for absolute-pointer kernels |
| `--allow-unanchored` | Accept an unproven CRC table; verify with `--ko` |

## Output

One tab-separated line per symbol:

    CRC    symbol    module    export type    namespace

With a kernel input, only `vmlinux` exports are written unless
`--add-module-exports` is set. Kernels older than 5.4 get no namespace column.

## Exit status

| Code | Meaning |
|---|---|
| 0 | File written. This alone does **not** mean the CRCs were verified |
| 2 | Extraction failed or bad arguments |
| 3 | CRC mismatch with modules or `--compare`; output is named `*.UNVERIFIED` |

## How it works

1. **Unpack.** Handles boot image v0-v4, vendor_boot, the MTK header, and gzip, lz4, xz,
   bzip2, lzma, zstd and lzo compression.
2. **Find the export tables.** If kallsyms can be parsed, the
   `__start___ksymtab*` symbols give their location. Otherwise the image is
   scanned for `struct kernel_symbol` arrays, using PREL32 offsets or
   absolute pointers.
3. **Locate the CRCs.** The linker places them here:

       __ksymtab[_gpl] | __kcrctab[_gpl] | [__kflagstab] | __ksymtab_strings

   A candidate must fit exactly between the export tables and the strings.
   Kernels before 7.1 split GPL symbols into `_gpl` tables; newer ones use
   `__kflagstab`.
4. **Cross-check.** For PREL32 tables with kallsyms available, export names
   are compared with the names at their addresses. More than 1% mismatches
   aborts the run.
5. **Verify**, when modules are available. The CRCs each module expects are compared with the
   extracted ones.
