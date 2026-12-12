#!/usr/bin/env python3
"""Read-only verifier for the exact MW3 Steam x64 iw5mp.exe analyzed by this repo.

Usage:
    py tools/verify_iw5mp_x64_profile.py C:\path\to\iw5mp.exe

This verifies file identity and static PE/string anchors only. It does not read
or modify a running game process and does not enable hooks or memory patches.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

EXPECTED_SHA256 = "e4e9531d807bc4b302db61460858ebf11af16a365f235f23688e2a885784b286"
EXPECTED_SIZE = 6_167_104
EXPECTED_TIMESTAMP = 0x6A743A5E
EXPECTED_IMAGE_BASE = 0x140000000
EXPECTED_SIZE_OF_IMAGE = 0x089BB000
EXPECTED_MACHINE = 0x8664
EXPECTED_OPTIONAL_MAGIC = 0x20B

# (file offset, VA) pairs are from the exact supplied image.
DVAR_ANCHORS = {
    "pt_migrationBandwidthBonusThreshold": (0x461CD0, 0x1404634D0),
    "pt_migrationBandwidthBonusPing": (0x461D48, 0x140463548),
    "pt_useHostPingForDesirability": (0x461DB8, 0x1404635B8),
    "partymigrate_pingtest_active": (0x4629D8, 0x1404641D8),
    "partymigrate_pingtest_retry": (0x462A28, 0x140464228),
    "partymigrate_pingtest_timeout": (0x462A80, 0x140464280),
    "partymigrate_selectiontime": (0x462AE0, 0x1404642E0),
    "partymigrate_pingtest_filterThreshold": (0x462B48, 0x140464348),
    "partymigrate_pingtest_minThreshold": (0x462BA8, 0x1404643A8),
    "partymigrate_cpuBonusThreshold": (0x462C88, 0x140464488),
    "partymigrate_cpuBonusPing": (0x462D00, 0x140464500),
    "partymigrate_logResults": (0x462DA0, 0x1404645A0),
    "partymigrate_broadcast_interval": (0x462E08, 0x140464608),
    "partymigrate_timeout": (0x462E68, 0x140464668),
    "partymigrate_timeoutmax": (0x462EE0, 0x1404646E0),
    "partymigrate_makeHostTimeout": (0x462F28, 0x140464728),
    "partymigrate_uploadtest_minThreshold": (0x462F98, 0x140464798),
    "partymigrate_preferSameHost": (0x463000, 0x140464800),
}

REQUIRED_STRINGS = (
    "steam_api64.dll",
    "SteamAPI_Init",
    "SteamMatchmaking",
    "SteamNetworking",
    "partymigrate_pingtest_useLegacyKillswitch",
    "partymigrate_useLegacyKillswitch",
    "MP_PICKING_NEW_HOST",
    "MP_MIGRATION_EVALUATING",
    "MP_MIGRATING_SESSION",
    "besthost%i:%i(c%s)",
    "bdBandwidthTestClient",
)

class ProfileError(Exception):
    pass

def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]

def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]

def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]

def c_string(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    if end < 0:
        return ""
    return data[offset:end].decode("ascii", errors="replace")

def parse_pe(data: bytes) -> dict:
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise ProfileError("Arquivo não possui cabeçalho DOS MZ válido.")
    pe_offset = u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ProfileError("Assinatura PE inválida ou truncada.")

    coff = pe_offset + 4
    machine = u16(data, coff)
    section_count = u16(data, coff + 2)
    timestamp = u32(data, coff + 4)
    optional_size = u16(data, coff + 16)
    optional = coff + 20
    if optional + optional_size > len(data) or optional_size < 112:
        raise ProfileError("Cabeçalho opcional PE inválido ou truncado.")

    magic = u16(data, optional)
    if magic != 0x20B:
        raise ProfileError(f"Formato não é PE32+ (magic={magic:#x}).")

    entry_rva = u32(data, optional + 16)
    image_base = u64(data, optional + 24)
    size_of_image = u32(data, optional + 56)
    size_of_headers = u32(data, optional + 60)
    directory_count = u32(data, optional + 108)
    directories = []
    directory_base = optional + 112
    for i in range(min(directory_count, 16)):
        if directory_base + 8 * (i + 1) > optional + optional_size:
            break
        directories.append((u32(data, directory_base + 8 * i),
                            u32(data, directory_base + 8 * i + 4)))

    section_base = optional + optional_size
    sections = []
    for i in range(section_count):
        off = section_base + i * 40
        if off + 40 > len(data):
            raise ProfileError("Tabela de seções PE truncada.")
        name = data[off:off + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
        virtual_size = u32(data, off + 8)
        virtual_address = u32(data, off + 12)
        raw_size = u32(data, off + 16)
        raw_offset = u32(data, off + 20)
        characteristics = u32(data, off + 36)
        if raw_offset + raw_size > len(data):
            raise ProfileError(f"Seção {name} ultrapassa o fim do arquivo.")
        sections.append({
            "name": name, "virtual_size": virtual_size,
            "virtual_address": virtual_address, "raw_size": raw_size,
            "raw_offset": raw_offset, "characteristics": characteristics,
        })

    def rva_to_file_offset(rva: int) -> int | None:
        if rva < size_of_headers:
            return rva if rva < len(data) else None
        for sec in sections:
            start = sec["virtual_address"]
            span = max(sec["virtual_size"], sec["raw_size"])
            if start <= rva < start + span:
                delta = rva - start
                if delta >= sec["raw_size"]:
                    return None
                result = sec["raw_offset"] + delta
                return result if result < len(data) else None
        return None

    return {
        "machine": machine, "section_count": section_count,
        "timestamp": timestamp, "optional_magic": magic,
        "entry_rva": entry_rva, "image_base": image_base,
        "size_of_image": size_of_image, "size_of_headers": size_of_headers,
        "directories": directories, "sections": sections,
        "rva_to_file_offset": rva_to_file_offset,
    }

def verify(path: Path) -> dict:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    pe = parse_pe(data)
    checks = []

    def check(label: str, condition: bool, actual: object) -> None:
        checks.append({"check": label, "passed": bool(condition), "actual": actual})
        if not condition:
            raise ProfileError(f"Falha: {label}; valor encontrado: {actual!r}")

    check("SHA-256 exato", digest == EXPECTED_SHA256, digest)
    check("tamanho do arquivo", len(data) == EXPECTED_SIZE, len(data))
    check("arquitetura AMD64", pe["machine"] == EXPECTED_MACHINE, hex(pe["machine"]))
    check("formato PE32+", pe["optional_magic"] == EXPECTED_OPTIONAL_MAGIC,
          hex(pe["optional_magic"]))
    check("timestamp PE", pe["timestamp"] == EXPECTED_TIMESTAMP, hex(pe["timestamp"]))
    check("ImageBase", pe["image_base"] == EXPECTED_IMAGE_BASE, hex(pe["image_base"]))
    check("SizeOfImage", pe["size_of_image"] == EXPECTED_SIZE_OF_IMAGE,
          hex(pe["size_of_image"]))

    section_names = {sec["name"] for sec in pe["sections"]}
    for name in (".text", ".rdata", ".data", ".pdata", ".bind"):
        check(f"seção {name}", name in section_names, sorted(section_names))

    exception_dir = pe["directories"][3] if len(pe["directories"]) > 3 else (0, 0)
    pdata = next((sec for sec in pe["sections"] if sec["name"] == ".pdata"), None)
    pdata_rva = pdata["virtual_address"] if pdata else 0
    pdata_end = pdata_rva + (pdata["virtual_size"] if pdata else 0)
    check("diretório de exceções dentro de .pdata",
          bool(exception_dir[0] and pdata and
               pdata_rva <= exception_dir[0] < pdata_end),
          {"exception_rva": hex(exception_dir[0]),
           "pdata_rva": hex(pdata_rva), "pdata_end": hex(pdata_end)})

    # Verify the exact unwind entries for the selection routine and comparator.
    pdata_entries = []
    if pdata:
        pdata_raw_offset = pdata["raw_offset"]
        pdata_raw_size = pdata["raw_size"]
        for entry_offset in range(pdata_raw_offset, pdata_raw_offset + pdata_raw_size - 11, 12):
            begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", data, entry_offset)
            if begin_rva and end_rva > begin_rva:
                pdata_entries.append((begin_rva, end_rva, unwind_rva))

    expected_functions = {
        "host migration candidate comparator": (0xF87E0, 0xF89D4, 0x4F4780),
        "host migration comparison wrapper": (0xFAAF0, 0xFAC75, 0x502F44),
        "host migration candidate evaluator": (0xF9871, 0xF9BBC, 0x5031D0),
    }
    for label, expected in expected_functions.items():
        matches = [entry for entry in pdata_entries if entry[0] == expected[0]]
        check(f".pdata {label}", matches == [expected],
              [[hex(value) for value in entry] for entry in matches])

    def verify_code_bytes(label: str, rva: int, expected: bytes) -> None:
        file_offset = pe["rva_to_file_offset"](rva)
        actual = data[file_offset:file_offset + len(expected)] if file_offset is not None else b""
        check(label, actual == expected, actual.hex() if actual else "(unmapped)")

    # The evaluator compares each candidate via the wrapper; the wrapper can
    # tail-jump into the CPU-bonus comparator. All bytes are build-specific.
    verify_code_bytes("candidate evaluator calls comparison wrapper",
                      0xF9991, bytes.fromhex("E8 5A 11 00 00"))
    verify_code_bytes("comparison wrapper dispatches to candidate comparator",
                      0xFAB27, bytes.fromhex("E9 B4 DC FF FF"))
    verify_code_bytes("comparator loads partymigrate_cpuBonusThreshold slot",
                      0xF8936, bytes.fromhex("48 8B 05 53 54 51 01"))
    verify_code_bytes("comparator loads partymigrate_cpuBonusPing slot",
                      0xF895D, bytes.fromhex("48 8B 05 34 54 51 01"))
    verify_code_bytes("evaluator reads partymigrate_selectiontime slot",
                      0xF9896, bytes.fromhex("48 8B 0D 0B 45 51 01"))
    verify_code_bytes("evaluator reads partymigrate_logResults slot",
                      0xF9A5A, bytes.fromhex("48 8B 05 3F 43 51 01"))

    for name, (expected_file_offset, expected_va) in DVAR_ANCHORS.items():
        encoded = name.encode("ascii") + b"\0"
        actual_offset = data.find(encoded)
        check(f"string {name}", actual_offset == expected_file_offset,
              None if actual_offset < 0 else hex(actual_offset))
        if actual_offset >= 0:
            actual_rva = None
            for sec in pe["sections"]:
                start = sec["raw_offset"]
                end = start + sec["raw_size"]
                if start <= actual_offset < end:
                    actual_rva = sec["virtual_address"] + actual_offset - start
                    break
            actual_va = pe["image_base"] + actual_rva if actual_rva is not None else None
            check(f"VA de {name}", actual_va == expected_va,
                  None if actual_va is None else hex(actual_va))

    for name in REQUIRED_STRINGS:
        check(f"âncora textual {name}", name.encode("ascii") in data, "presente/ausente")

    return {
        "file": str(path.resolve()),
        "sha256": digest,
        "file_size": len(data),
        "machine": hex(pe["machine"]),
        "timestamp": hex(pe["timestamp"]),
        "image_base": hex(pe["image_base"]),
        "size_of_image": hex(pe["size_of_image"]),
        "entry_va": hex(pe["image_base"] + pe["entry_rva"]),
        "sections": [
            {"name": sec["name"], "rva": hex(sec["virtual_address"]),
             "virtual_size": hex(sec["virtual_size"]),
             "raw_offset": hex(sec["raw_offset"]),
             "raw_size": hex(sec["raw_size"])}
            for sec in pe["sections"]
        ],
        "checks_passed": len(checks),
        "checks": checks,
        "result": "PASS",
    }

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iw5mp_exe", type=Path, help="caminho do iw5mp.exe a verificar")
    parser.add_argument("--json", action="store_true", help="imprime o relatório em JSON")
    args = parser.parse_args()
    try:
        report = verify(args.iw5mp_exe)
    except (OSError, struct.error, ProfileError) as exc:
        print(f"FALHA: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print("PERFIL MW3 STEAM x64: PASS")
        print(f"Arquivo: {report['file']}")
        print(f"SHA-256: {report['sha256']}")
        print(f"PE: AMD64 | timestamp={report['timestamp']} | "
              f"ImageBase={report['image_base']} | SizeOfImage={report['size_of_image']}")
        print(f"Entry point: {report['entry_va']}")
        print(f"Validações concluídas: {report['checks_passed']}")
        print("Este resultado confirma apenas a identidade e âncoras estáticas; "
              "não valida host election nem autoriza alteração de memória.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
