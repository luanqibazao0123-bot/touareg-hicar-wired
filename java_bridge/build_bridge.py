#!/usr/bin/env python3
"""
Build, test, Java 1.4 bytecode audit (major <= 48), and package VWHicarBridge.jar
for VW Touareg CR7 (MH2p P2878 / IBM J9 -jcl:foun11).

Uses local ecj.jar (-source 1.4 -target 1.4) when available, with JDK 8 javac fallback.
"""
import argparse
import glob
import hashlib
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
OUT_STUBS = os.path.join(BUILD, "stubs")
OUT_PROD = os.path.join(BUILD, "prod")
OUT_TEST = os.path.join(BUILD, "test")
DIST = os.path.join(HERE, "dist")

DEFAULT_ECJ_CANDIDATES = [
    os.environ.get("ECJ_JAR", ""),
    r"C:\Users\Administrator\.gemini\antigravity\brain\7b3aaeed-cc59-4d5b-8bf9-7b79af577936\scratch\tools\ecj.jar",
]

DEFAULT_JDK_CANDIDATES = [
    os.environ.get("JDK8_HOME", ""),
    r"C:\Users\Administrator\.gemini\antigravity\scratch\touareg-scrcpy\tools\jdk8\jdk8u514-b01",
    r"C:\Users\Administrator\.gemini\antigravity\scratch\touareg-m-dash\jdk8\jdk8u432-b06",
]


def find_existing(paths, suffix=""):
    for p in paths:
        if not p:
            continue
        full = os.path.join(p, suffix) if suffix else p
        if os.path.exists(full):
            return full
    return None


def run(cmd, label):
    print(f"=== {label} ===")
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if p.stdout.strip():
        print(p.stdout.rstrip())
    if p.returncode != 0:
        raise SystemExit(f"FAILED ({p.returncode}): {label}")
    return p.stdout


def main():
    ap = argparse.ArgumentParser(description="Build & verify VWHicarBridge.jar (Java 1.4)")
    ap.add_argument("--ecj", default=None, help="Path to ecj.jar")
    ap.add_argument("--jdk", default=None, help="Path to JDK 8 home")
    args = ap.parse_args()

    ecj_jar = args.ecj or find_existing(DEFAULT_ECJ_CANDIDATES)
    jdk_home = args.jdk or find_existing(DEFAULT_JDK_CANDIDATES, os.path.join("bin", "java.exe"))
    if jdk_home and jdk_home.endswith("java.exe"):
        jdk_home = os.path.dirname(os.path.dirname(jdk_home))
    if not jdk_home:
        raise SystemExit("JDK 8 not found! Set JDK8_HOME or pass --jdk")

    java_exe = os.path.join(jdk_home, "bin", "java.exe")
    javac_exe = os.path.join(jdk_home, "bin", "javac.exe")
    jar_exe = os.path.join(jdk_home, "bin", "jar.exe")
    javap_exe = os.path.join(jdk_home, "bin", "javap.exe")
    rt_jar = os.path.join(jdk_home, "jre", "lib", "rt.jar")
    ecj_java_exe = shutil.which("java") or java_exe

    print(f"JDK8     : {jdk_home}")
    print(f"ECJ      : {ecj_jar if ecj_jar else '(fallback to javac -source 1.4 -target 1.4)'}")
    print(f"ECJ_JAVA : {ecj_java_exe}")

    if os.path.exists(BUILD):
        shutil.rmtree(BUILD)
    os.makedirs(OUT_STUBS, exist_ok=True)
    os.makedirs(OUT_PROD, exist_ok=True)
    os.makedirs(OUT_TEST, exist_ok=True)
    os.makedirs(DIST, exist_ok=True)

    stub_files = sorted(glob.glob(os.path.join(HERE, "stubs", "org", "osgi", "framework", "*.java")))
    prod_files = sorted(glob.glob(os.path.join(HERE, "src", "vwhicar", "*.java")))
    test_files = sorted(glob.glob(os.path.join(HERE, "test", "**", "*.java"), recursive=True))

    if ecj_jar:
        bcp = ["-bootclasspath", rt_jar] if os.path.exists(rt_jar) else []
        run([ecj_java_exe, "-jar", ecj_jar, "-source", "1.4", "-target", "1.4", "-nowarn",
             "-encoding", "UTF-8"] + bcp + ["-d", OUT_STUBS] + stub_files,
            "1. Compile OSGi stubs (ecj.jar -source 1.4 -target 1.4)")
        run([ecj_java_exe, "-jar", ecj_jar, "-source", "1.4", "-target", "1.4", "-nowarn",
             "-encoding", "UTF-8"] + bcp + ["-classpath", OUT_STUBS, "-d", OUT_PROD] + prod_files,
            "2. Compile VWHicarBridge prod (ecj.jar -source 1.4 -target 1.4)")
    else:
        run([javac_exe, "-source", "1.4", "-target", "1.4", "-Xlint:-options",
             "-encoding", "UTF-8", "-d", OUT_STUBS] + stub_files,
            "1. Compile OSGi stubs (javac -source 1.4 -target 1.4)")
        run([javac_exe, "-source", "1.4", "-target", "1.4", "-Xlint:-options",
             "-encoding", "UTF-8", "-classpath", OUT_STUBS, "-d", OUT_PROD] + prod_files,
            "2. Compile VWHicarBridge prod (javac -source 1.4 -target 1.4)")

    if test_files:
        cp_sep = ";" if os.name == "nt" else ":"
        run([javac_exe, "-encoding", "UTF-8", "-classpath", f"{OUT_STUBS}{cp_sep}{OUT_PROD}",
             "-d", OUT_TEST] + test_files,
            "3a. Compile HicarBridgeTest")
        run([java_exe, "-classpath", f"{OUT_STUBS}{cp_sep}{OUT_PROD}{cp_sep}{OUT_TEST}",
             "vwhicar.HicarBridgeTest"],
            "3b. Run HicarBridgeTest")

    # 4. Build VWHicarBridge.jar with independent OSGi MANIFEST.MF
    manifest_text = (
        "Manifest-Version: 1.0\r\n"
        "Bundle-SymbolicName: vwhicar.VWHicarBridge\r\n"
        "Bundle-Name: VWHicarBridge\r\n"
        "Bundle-Version: 2.0.0\r\n"
        "Bundle-ManifestVersion: 2\r\n"
        "Bundle-Activator: vwhicar.Activator\r\n"
        "Import-Package: org.osgi.framework\r\n"
        "\r\n"
    )
    mf_path = os.path.join(BUILD, "MANIFEST.MF")
    with open(mf_path, "wb") as f:
        f.write(manifest_text.encode("utf-8"))

    jar_path = os.path.join(DIST, "VWHicarBridge.jar")
    if os.path.exists(jar_path):
        os.remove(jar_path)
    run([jar_exe, "cfm", jar_path, mf_path, "-C", OUT_PROD, "vwhicar"],
        "4. Package VWHicarBridge.jar")

    # 5. Strict bytecode audit (every .class in JAR <= 48 + zero Java 5+ APIs)
    print("=== 5. Strict Java 1.4 Bytecode Audit (major <= 48) ===")
    sys.path.insert(0, HERE)
    import verify_bytecode
    cls_cnt = verify_bytecode.audit_target(jar_path, javap_exe)

    jar_bytes = open(jar_path, "rb").read()
    jar_sha = hashlib.sha256(jar_bytes).hexdigest()
    print("\n================================================================")
    print(" VWHicarBridge.jar BUILD & AUDIT SUCCESS!")
    print(f" JAR     : {jar_path}")
    print(f" CLASSES : {cls_cnt} (100% major <= 48)")
    print(f" SIZE    : {len(jar_bytes)} B")
    print(f" SHA256  : {jar_sha}")
    print("================================================================")


if __name__ == "__main__":
    main()
