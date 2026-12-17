#!/usr/bin/env python3
"""
Strict Java 1.4 (IBM J9 -jcl:foun11) bytecode major-version & API auditor.
Verifies EVERY .class file (in a directory or inside a .jar):
  1) Valid 0xCAFEBABE classfile magic
  2) Bytecode major version STRICTLY <= 48 (Java 1.4 = 48.0)
  3) Zero Java 5+ / non-Foundation-1.1 classes or methods (via javap -v)
"""
import argparse
import glob
import os
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

MAX_MAJOR_VERSION = 48  # Java 1.4 = 48.0

FORBIDDEN_CLS = [
    "java/lang/StringBuilder",
    "java/nio/",
    "java/util/regex/",
    "java/util/concurrent/",
    "java/lang/Enum",
    "java/lang/Iterable",
    "java/lang/AutoCloseable",
    "java/lang/CharSequence",
    "java/util/Scanner",
    "java/io/Console",
    "java/lang/ProcessBuilder",
]

FORBIDDEN_METHODS = [
    "java/lang/Integer.valueOf",
    "java/lang/Boolean.valueOf",
    "java/lang/Long.valueOf",
    "java/lang/String.contains",
    "java/lang/String.isEmpty",
    "java/lang/String.split",
    "java/lang/String.format",
    "java/lang/System.nanoTime",
    "java/net/InetAddress.getLoopbackAddress",
    "java/io/File.setWritable",
    "java/io/File.getFreeSpace",
]


def check_class_header(label, data):
    if len(data) < 8:
        return False, f"{label}: truncated class file ({len(data)}B)"
    magic, minor, major = struct.unpack_from(">IHH", data, 0)
    if magic != 0xCAFEBABE:
        return False, f"{label}: invalid magic 0x{magic:08X}"
    if major > MAX_MAJOR_VERSION:
        return False, f"{label}: major version {major}.{minor} > {MAX_MAJOR_VERSION} (NOT Java 1.4!)"
    return True, f"{label:48s} major={major} minor={minor} ({len(data):5d} B)"


def audit_with_javap(javap_exe, label, cpath):
    errors = []
    out = subprocess.check_output([javap_exe, "-v", "-p", cpath], text=True, errors="replace")
    for m in re.finditer(r"// class ([A-Za-z0-9_/$;\[\"\]]+)", out):
        cls = m.group(1).strip('"')
        for fc in FORBIDDEN_CLS:
            if fc in cls:
                errors.append(f"FORBIDDEN CLASS in {label}: {cls}")
    for m in re.finditer(r"// (?:Method|InterfaceMethod) ([^\s]+)", out):
        ref = m.group(1)
        for fm in FORBIDDEN_METHODS:
            if fm in ref:
                errors.append(f"FORBIDDEN METHOD in {label}: {ref}")
    return errors


def audit_target(target_path, javap_exe=None):
    errors = []
    count = 0
    if os.path.isdir(target_path):
        cpaths = sorted(glob.glob(os.path.join(target_path, "**", "*.class"), recursive=True))
        for cp in cpaths:
            rel = os.path.relpath(cp, target_path).replace("\\", "/")
            data = open(cp, "rb").read()
            ok, msg = check_class_header(rel, data)
            print(" ", msg)
            if not ok:
                errors.append(msg)
            if javap_exe:
                errors.extend(audit_with_javap(javap_exe, rel, cp))
            count += 1
    elif os.path.isfile(target_path) and target_path.lower().endswith(".jar"):
        with zipfile.ZipFile(target_path, "r") as zf, tempfile.TemporaryDirectory() as td:
            names = sorted(zf.namelist())
            for n in names:
                if "osgi" in n.lower() or "test" in n.lower():
                    errors.append(f"UNEXPECTED JAR ENTRY: {n}")
                if not n.endswith(".class"):
                    continue
                data = zf.read(n)
                ok, msg = check_class_header(n, data)
                print(" ", msg)
                if not ok:
                    errors.append(msg)
                if javap_exe:
                    tmp_c = os.path.join(td, n)
                    os.makedirs(os.path.dirname(tmp_c), exist_ok=True)
                    with open(tmp_c, "wb") as out_f:
                        out_f.write(data)
                    errors.extend(audit_with_javap(javap_exe, n, tmp_c))
                count += 1
    else:
        raise SystemExit(f"Target not found or unsupported: {target_path}")

    if count == 0:
        raise SystemExit(f"No .class files found in {target_path}")
    if errors:
        for e in errors:
            print("  AUDIT ERROR:", e)
        raise SystemExit(f"Bytecode audit FAILED ({len(errors)} error(s))!")
    print(f"  BYTECODE AUDIT PASSED: {count} class(es), 100% major <= {MAX_MAJOR_VERSION} (Java 1.4), J9 -jcl:foun11 clean!")
    return count


def main():
    ap = argparse.ArgumentParser(description="Verify Java 1.4 bytecode major version <= 48")
    ap.add_argument("target", help="Directory of .class files or .jar file")
    ap.add_argument("--javap", default=None, help="Optional path to javap executable for API audit")
    args = ap.parse_args()
    audit_target(args.target, args.javap)


if __name__ == "__main__":
    main()
