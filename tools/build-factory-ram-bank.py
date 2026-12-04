"""Produce the public WR3000 v1 factory carrier from a verified BASE bank and compact release."""
import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

ARCH = "aarch64_cortex-a53"
BOARD = "cudy,wr3000-v1"
RELEASE = "25.12.5"
BANK_NAME = "foxhole-ram-bootstrap-bank"
SIGNER = "fa220a28fd8662fc5f617f46594bafe2415b4f605136570dc3c446caeb7d1ef1"
TOOLS = Path(__file__).resolve().parent

def require(condition, message):
    if not condition:
        raise ValueError(message)

def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def exact_file(path, digest):
    require(path.is_file() and not path.is_symlink() and hash_file(path) == digest, "Digest mismatch: " + path.name)
    return path

def write_json(path, value):
    with path.open("x") as out:
        json.dump(value, out, sort_keys=True, separators=(",", ":"))
        out.write("\n")
    path.chmod(0o644)

def inventory(directory, prefix):
    result = []
    for path in [directory, *sorted(directory.rglob("*"))]:
        info = path.lstat()
        require((stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) and not info.st_mode & 0o022, path.name)
        is_file = path.is_file()
        result.append(dict(path=(prefix / path.relative_to(directory)).as_posix(), type="file" if is_file else "directory",
            mode=stat.S_IMODE(info.st_mode), bytes=info.st_size if is_file else 0,
            sha256=hash_file(path) if is_file else None, linkTarget=None))
    return result

def build(args):
    source = args.bundle.resolve()
    require(not args.output.exists() and args.output.parent.is_dir(), "New output file required")
    exact_file(source / "SHA256SUMS", args.manifest_sha256)
    sums = {}
    for line in (source / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        require(Path(name).name == name and name not in sums and len(digest) == 64, "Invalid manifest")
        sums[name] = digest
    def asset(name):
        return exact_file(source / name, sums[name])
    key = exact_file(asset("foxhole-openwrt-apk.pem"), SIGNER)
    catalog = json.loads(asset("package-catalog.json").read_bytes())
    require(catalog["schema"] == 2 and catalog["development"] is False, "A qualified compact catalog is required")
    platforms = [p for p in catalog["platforms"] if p.get("freshInstallBoard") == {"boardName":BOARD,"storageMode":"ram"}
        and p["supportedOpenWrt"] == [RELEASE] and p["architecture"] == ARCH and p["supportedTargets"] == ["mediatek/filogic"]]
    require(len(platforms) == 1, "Exactly one stock WR3000 v1 RAM platform required")
    platform = platforms[0]
    entries = [r["entry"] for r in platform["clients"] if r["id"] == "hysteria2" and r["storage"] == "ram"]
    require(len(entries) == 1, "Exactly one Hysteria2 RAM slot required")
    entry = entries[0]
    pkg_name = entry["packageName"]
    require(pkg_name == "foxcore-engine-hysteria2-ram-" + entry["manifestSha256"] and entry["architecture"] == ARCH, "Malformed slot identity")
    apk_file = asset(pkg_name + "-" + entry["packageVersion"] + ".apk")
    exact_file(apk_file, entry["packageSha256"])
    index = exact_file(asset("engines.adb"), entry["indexSha256"])
    binary = exact_file(asset("engine-hysteria2-" + ARCH + "-" + entry["binarySha256"] + ".bin"), entry["binarySha256"])
    require(binary.stat().st_size == entry["binaryBytes"], "Unexpected engine length")
    original = exact_file(args.previous_bank, args.previous_sha256)
    public_source = "usr/share/foxhole-ram-bootstrap-bank"
    metadata = platform["basePackage"]
    require(metadata["file"] == "foxhole-openwrt-client-1.0.9-r2.apk", "Exact managed RAM BASE required")
    exact_file(asset(metadata["file"]), metadata["sha256"])
    witness = exact_file(asset(platform["stockFactoryInventory"]["file"]), platform["stockFactoryInventory"]["sha256"])
    with tempfile.TemporaryDirectory(dir=args.output.parent) as temporary:
        work = Path(temporary)
        keys = work / "keys"
        keys.mkdir()
        shutil.copyfile(key, keys / key.name)
        native = [str(args.apk.resolve()), "--no-network", "--no-cache", "--keys-dir", str(keys)]
        def apk(*cmd):
            return subprocess.check_output([*native, *map(str, cmd)], env={**os.environ, "LC_ALL":"C","SOURCE_DATE_EPOCH":str(args.source_date_epoch)})
        for f in (original, apk_file, index):
            apk("verify", f)
        expected_version = "1.0.9-r3"
        old = json.loads(apk("adbdump","--format","json",original))
        require(old["info"]["name"] == BANK_NAME and old["info"]["arch"] == ARCH and old["info"]["version"] == "1.0.9-r2"
            and not old.get("scripts") and not old.get("triggers"), "Unexpected input BASE bank")
        engine_info = json.loads(apk("adbdump","--format","json",apk_file))["info"]
        records = json.loads(apk("adbdump","--format","json",index))["packages"]
        selected = [r for r in records if r["name"] == pkg_name]
        require(len(selected) == 1 and selected[0]["hashes"] == engine_info["hashes"] and selected[0]["version"] == entry["packageVersion"]
            and selected[0]["file-size"] == apk_file.stat().st_size and engine_info["name"] == pkg_name and engine_info["arch"] == ARCH,
            "Module-to-index binding")
        payload, engine = work/"payload", work/"module"
        payload.mkdir(mode=0o755); engine.mkdir(mode=0o755)
        apk("extract", "--destination", payload, original)
        apk("extract", "--destination", engine, apk_file)
        root = payload/public_source
        bank_json = root/"bank.json"
        bank = json.loads(bank_json.read_bytes())
        require(bank["baseSha256"] == metadata["sha256"] and bank["version"] == bank["baseVersion"] == "1.0.9-r2"
            and bank["hostNativePackageCount"] == 75 and len(bank["mounts"]) <= 96, "Unrelated bank BASE")
        require(not (root/"adapters/factory").exists(), "Input already includes a factory supplement")
        supplement = root/"adapters/factory"
        supplement.mkdir(mode=0o755)
        slot = engine/"usr/libexec/foxhole/engines/hysteria2"/entry["manifestSha256"]
        legal = engine/"usr/share/licenses"/pkg_name
        expected_slot = {"foxcore-cli":entry["executableSha256"],"slot.json":entry["manifestSha256"],
            "core-producer.json":entry["producerSha256"],"capabilities.json":entry["capabilitiesSha256"]}
        for name,h in expected_slot.items():
            exact_file(slot/name,h)
        exact_file(legal/"LEGAL-PROVENANCE.json",entry["legalProvenanceSha256"])
        require({x.name for x in slot.iterdir()} == set(expected_slot), "Unexpected slot payload")
        require({x.name for x in legal.iterdir()} == {"LEGAL-PROVENANCE.json","THIRD_PARTY_NOTICES.md","LICENSE","DEPENDENCY-LICENSES.txt","RUNTIME-NOTICES.txt"},
            "Unexpected module notices")
        for folder,dest in ((slot,"slot"),(legal,"notices")):
            require(all(f.is_file() and not f.is_symlink() for f in folder.iterdir()), "Non-regular module content")
            shutil.copytree(folder,supplement/dest)
        shutil.copyfile(binary, supplement/"foxcore-cli")
        (supplement/"foxcore-cli").chmod(0o700)
        for tool in ["ram-factory-ip-full.sh","ram-factory-runtime.uc","ram-factory-register.uc"]:
            shutil.copyfile(TOOLS/tool, supplement/tool)
            (supplement/tool).chmod(0o755 if tool.endswith(".sh") else 0o644)
        kernel_modules = list((root/"root/lib/modules").glob("*/tun.ko"))
        require(len(kernel_modules) == 1 and not kernel_modules[0].is_symlink(), "Signed stock kernel TUN required")
        kernel = kernel_modules[0].parent.name
        require(kernel == "6.12.94" and b"vermagic="+kernel.encode()+b" " in kernel_modules[0].read_bytes(), "Wrong TUN kernel ABI")
        write_json(supplement/"factory.json",dict(schema=1,board=BOARD,osRelease=RELEASE,target="mediatek/filogic",architecture=ARCH,
            stockWitnessSha256=hash_file(witness),kernelRelease=kernel,tunSha256=hash_file(kernel_modules[0]),engine=entry))
        bank["version"] = expected_version
        bank["files"] = sorted(bank["files"] + inventory(supplement,Path("adapters/factory")),key=lambda r:r["path"])
        bank_json.unlink()
        write_json(bank_json,bank)
        built = work/"factory-bank.apk"
        apk("mkpkg","--files",payload,"--xattrs=no","--compat","3.0.0_pre1","--output",built,
            "--info","name:"+BANK_NAME,"--info","version:"+expected_version,"--info","arch:"+ARCH,
            "--info","description:Verified WR3000 v1 stock recovery carrier with isolated Hysteria2")
        require(0 < built.stat().st_size <= 33554432, "Carrier exceeds the native recovery limit")
        os.link(built,args.output)
        print(json.dumps({"role":"unsigned-factory-carrier","version":expected_version,"baseVersion":bank["baseVersion"],
            "archiveSha256":hash_file(args.output),"archiveBytes":args.output.stat().st_size,
            "previousBankSha256":args.previous_sha256,"baseSha256":bank["baseSha256"],"records":len(bank["files"])},sort_keys=True))

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle",required=True,type=Path)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--previous-bank",required=True,type=Path)
    p.add_argument("--previous-sha256",required=True)
    p.add_argument("--apk",required=True,type=Path)
    p.add_argument("--source-date-epoch",required=True,type=int)
    p.add_argument("--output",required=True,type=Path)
    build(p.parse_args())
