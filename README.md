# PGEM10 GhostLock Preload Builder

Port of [koaaN/x9u-preload-builder](https://github.com/koaaN/x9u-preload-builder)
(X9 Ultra, kernel 6.12) to **OPPO Find X6 Pro (PGEM10, SM8550 kalama, kernel
5.15)** exploiting **CVE-2026-43499 "GhostLock"** — the `rt_mutex`/`futex` PI
use-after-free — to gain root from ADB and unlock the bootloader for
CN→global ROM conversion.

## What this repo is

The upstream toolchain recovers every kernel offset (kallsyms, BTF struct
layout, real measured stack frames) from a `boot.img` + `xbl_config.img` pair
and bakes them into `target.h`, which the preload exploit compiles against.
This repo carries the 5.15-specific adaptations so the same pipeline produces
a working `preload.so` for PGEM10 kernels (validated on `16.0.1.300(CN01)`).

## Quick start

```bash
# 1. Get firmware blobs: boot.img + xbl_config.img of the target build
#    (e.g. ColorOS PGEM10_16.0.5.1301(CN01) H.12)

# 2. Generate target.h
python generate_target.py \
    --boot boot.img --xbl-config xbl_config.img \
    --llvm-objdump llvm-objdump \
    -o source/src/target.h

# 3. Build preload.so + embedded su_daemon
cd source && make preload NDK_ROOT=/path/to/android-ndk-r27d
```

If `xbl_config.img` is unavailable, pass the physical layout manually
(SM8550: RAM base `0x80000000`, kernel load `0x80080000`):

```bash
python generate_target.py --boot boot.img \
    --phys-offset 0x80000000 --kernel-phys-load 0x80080000 \
    --llvm-objdump llvm-objdump -o source/src/target.h
```

## 5.15 port layer (what changed vs upstream X9U)

### `generate_target.py`

| Problem on OPPO GCC 5.15 kernels | Adaptation |
|---|---|
| `__arm64_sys_*` kallsyms labels point at leading `_copy_*_user.N` cold clones, not the syscall bodies | Call-graph resolution: pselect6 → `kern_select` → `do_select` detected structurally |
| `do_select` label actually points at `poll_select_finish`; real `do_select` sits under `set_fd_set` label | fdset-buffer heuristic: ≥3 regs sharing one `add xN, sp, #imm` with a `mov` to `x0` |
| Callees may sit at *lower* `.text` addresses than callers | Range check bound by `_etext`, not caller position |
| `nfulnl_logger`/`sysctl_bootid` symbols misaligned ±1–4 bytes | BTF-triangulated start resolution (name/type/logfn pattern) |
| `nfnetlink_log_init`, `nf_loggers`, `random_boot_id`, `__init_task`, `kallsyms_*` symbols trimmed | Fallbacks: procname-scan of `ctl_table` for `boot_id`; kallsyms-derived slot with unverified flag |
| `rt_mutex_waiter` uses pre-6.x layout (`tree_entry`/`pi_tree_entry` + direct `prio`/`deadline`) | Dual-layout emission: `RT_MUTEX_WAITER_LAYOUT` 1 (old) / 2 (new) |

### `source/src` consumers

- `slide.c` / `fops.c`: two `words[]` table variants — 14-word new layout vs
  11-word old layout where `prio` (u32 @+68) packs into the `wake_state` word
  (u64 @+64) as `(FAKE_WAITER_PRIO << 32) | 3`.
- `common.h`: `LAST_WAITER_WORD` (10 vs 13) derived from the same macro.

## Verified values (16.0.1.300 kernel, SHA-256
`a3271938b650b169a3adb6a84ee0863e695381b03e5b39a1815ddf30724fca69`)

| Key | Value |
|---|---|
| `PSELECT_WAITER_WORD_SHIFT` | 19 — overlap exists (11 waiter words inside 30 fdset words) |
| `RT_MUTEX_WAITER_LAYOUT` | 1 |
| chain | `pselect6 → kern_select(0xf03064) → do_select(0x513934)` |
| futex wrapper | `__arm64_sys_futex` 0x93968, do_futex inlined, `futex_wait_requeue_pi` @0xc32958 |
| waiter stack slot | `x29-0x28` = `sp+0x38` |

Prebuilt artifact for 16.0.1.300 is in `artifacts/` — DO NOT flash it on any
other kernel build; regenerate `target.h` per firmware.

## Firmware status

- 16.0.1.300 (H.06, kernel 5.15.167): full pipeline validated, `preload.so` builds.
- **16.0.5.1301 (H.12, kernel 5.15.197)**: firmware zip is cloud-share-gated
  (quark/baidu login). GhostLock fix commit `3bfdc63936dd` status on 5.15.197
  unverified — check before investing in a device run.
- xyxdaily confirmed the bug on PGEM10 5.15.149 (FUTEX_CMP_REQUEUE_PI ret=1).

## Credits

- koaaN — original X9U builder (architecture, kernelsnitch, preload chain)
- xyxdaily — PGEM10 research & kaslr_perf port notes
- CVE-2026-43499 (GhostLock) discovery credits belong to the original reporter
