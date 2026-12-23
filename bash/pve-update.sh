#!/bin/bash
# Proxmox VE 8 / 9 · 同大版本更新 · UTF-8 / LF
# 下载到宿主机后也可以执行 bash pve-update.sh --help
# GitHub 示例（替换 OWNER / REPO / main），由 root 执行
#   curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/main/pve-update.sh | bash -s -- --dry-run
#   curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/main/pve-update.sh | bash -s -- -y
# 默认保留 FRR 软件包。需要更新 FRR 时，显式传入 --upgrade-frr。
# 使用一个完整的 Bash 命令组。读到文件末尾的右花括号后才会启动 Python。
{
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8
if [[ ! -x /usr/bin/python3 ]]; then
    echo '缺少 /usr/bin/python3。请在 PVE 宿主机上执行。' >&2
    exit 1
fi
exec /usr/bin/python3 -I -u /dev/fd/3 "$@" 3<<'PY'
import argparse
import contextlib
import fcntl
import os
import platform
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

VERSION = "2.0.0"
APT = Path("/etc/apt")
PARTS = APT / "sources.list.d"
MANAGED = PARTS / "pve-update.sources"
KEY = APT / "keyrings/pve-update-frr.gpg"
PVE_KEYS = [Path("/usr/share/keyrings/proxmox-archive-keyring.gpg"),
            APT / "trusted.gpg.d/proxmox-release-bookworm.gpg"]
FRR = "https://deb.frrouting.org/frr"
# 限定本源可用的 FRR 签名者。密钥材料只从 FRR 官方 HTTPS 地址获取。
SIGNERS = ("4A56C7738BB3F81595A805D2A832769908F13ED1 "
           "3D9968AC9AE7BE1169288DDB1FD5839895F57FDA "
           "BBC9ACA9D13025A2C186FF7F741E92A1F6E3975B "
           "A90FC36D9429409798E9C2D874DEED43AB194DBF")
BACKUPS = Path("/var/backups")
LOCK = Path("/run/pve-update.lock")
CHANNEL = r"frr-(?:stable|rc|[0-9]+(?:\.[0-9]+)?)"


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def output(*cmd):
    return sp.check_output(cmd, text=True).strip()


def prepare_stdin(args):
    """在改动系统之前处理好管道输入。软件包安装程序不读取脚本正文。"""
    if args.yes or args.repos_only or args.dry_run:
        with open(os.devnull, "rb") as stream:
            os.dup2(stream.fileno(), 0)
    elif not sys.stdin.isatty():
        try:
            with open("/dev/tty", "rb") as terminal:
                os.dup2(terminal.fileno(), 0)
        except OSError as err:
            raise RuntimeError("未找到可交互的终端，未改动系统。可使用 ssh -t、--repos-only 或 -y。") from err
        require(sys.stdin.isatty(), "无法连接终端，已在改动前停止。")


def detect():
    info = platform.freedesktop_os_release()
    suite = info.get("VERSION_CODENAME", "")
    status = output("dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "pve-manager")
    m = re.match(r"installed (?:\d+:)?([89])\.", status)
    require(info.get("ID") == "debian" and m and
            {"8": "bookworm", "9": "trixie"}[m[1]] == suite,
            f"只支持已安装的 PVE 8 / Bookworm 或 PVE 9 / Trixie。同一节点版本不匹配时请先核对 pveversion -v。当前 {status}，{suite}")
    print(f"[1/4] 主机 {platform.node()}   pve-manager {status.split()[-1]}   Debian {suite}")
    keys = PVE_KEYS if suite == "bookworm" else PVE_KEYS[:1]
    key = next((k for k in keys if k.is_file() and k.stat().st_size), None)
    require(key, "缺少 Proxmox 发行版密钥环，请先检查 proxmox-archive-keyring。")
    return suite, key


def fields(part, legacy):
    """只读取启用的源。分隔行和无关源按原样写回。"""
    if legacy:
        line = part.partition("#")[0].strip()
        m = re.fullmatch(r"(deb(?:-src)?)\s+(?:\[([^]]*)\]\s+)?(\S+)\s+(\S+)(?:\s+(.*))?", line)
        if not m:
            return {}
        typ, opts, uri, suite, comps = m.groups()
        return {"types": typ, "uris": uri, "suites": suite, "components": comps or "",
                **{x.partition("=")[0].lower(): x.partition("=")[2] for x in (opts or "").split()}}
    result, name = {}, None
    for line in part.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line[0].isspace() and name:
            result[name] += " " + line.strip()
        elif ":" in line:
            name, val = line.split(":", 1)
            name = name.lower()
            result[name] = val.strip()
    return {} if result.get("enabled", "").lower() in ("no", "false", "0", "off") else result


def identify(uri):
    m = re.fullmatch(r"https?://(?:enterprise|download)\.proxmox\.com/debian/(pve|ceph-[a-z0-9-]+)/?", uri, re.I)
    if m:
        return m[1].lower()
    if re.fullmatch(r"https?://deb\.frrouting\.org/frr/?", uri, re.I):
        return "frr"
    return None


def plan(suite, key, channel):
    files = [APT / "sources.list"] + sorted(p for p in PARTS.iterdir()
            if re.fullmatch(r"[a-zA-Z0-9_.-]+\.(list|sources)", p.name))
    old, chunks, records = {}, {}, []
    ceph, trains, amd64_only = set(), set(), set()
    local_debian = False
    for path in files:
        if not path.is_file():
            continue
        legacy = path.suffix == ".list"
        old[path] = path.read_bytes()
        data = old[path].decode("utf-8", "surrogateescape")
        chunks[path] = (data.splitlines(True) if legacy else
                        re.split(r"(?m)(^[ \t]*\r?\n)", data))
        for i, part in enumerate(chunks[path]):
            f = fields(part, legacy)
            uris = f.get("uris", "").split()
            if not uris:
                continue
            suites = set(f.get("suites", "").split())
            comps = set(f.get("components", "").split())
            kinds = {identify(u) for u in uris} - {None}
            if not kinds:
                if "main" in comps and "deb" in f.get("types", "").split():
                    local_debian |= suite in suites
                    wrong = "bookworm" if suite == "trixie" else "trixie"
                    require(not any(x.split("-")[0] == wrong for x in suites),
                            f"{path} 仍有其他 {wrong} main 源，请先核对该条目。")
                require(comps.isdisjoint({"pve-enterprise", "pve-no-subscription", "pve-test", "pvetest"}),
                        f"{path} 包含自定义 PVE 镜像，未自动覆盖。")
                continue
            require(len(uris) == 1 and f.get("types") == "deb",
                    f"{path} 的目标条目包含多个 URI 或源码包，请先拆分。")
            kind = kinds.pop()
            arch = f.get("architectures", f.get("arch"))
            require(arch in (None, "amd64") and not
                    {"arch+", "arch-", "architectures-add", "architectures-remove"} & f.keys(),
                    f"{path} 含自定义架构限制，已停止以保留原设置。")
            if arch:
                amd64_only.add(kind)
            require(suites and suites <= ({"bookworm", "trixie"} if suite == "trixie" else {"bookworm"}),
                    f"{path} 的 {kind} 发行版与本机不匹配，停止跨版本操作。")
            if kind == "frr":
                trains.update(comps)
            elif kind.startswith("ceph-"):
                ceph.add(kind)
                require(comps <= {"no-subscription", "enterprise"}, f"{path} 有非标准 Ceph 组件。")
            else:
                require(comps <= {"pve-no-subscription", "pve-enterprise"}, f"{path} 有非标准 PVE 组件。")
            records.append((path, i, kind, f))
    require(local_debian, f"没有找到启用的 Debian {suite} main 基础源。")
    allowed = {"ceph-squid", "ceph-tentacle"} if suite == "trixie" else {"ceph-quincy", "ceph-reef", "ceph-squid"}
    require(len(ceph) <= 1 and ceph <= allowed, f"请核对 Ceph 分支 {sorted(ceph)}，脚本不会切换 Ceph 大版本。")
    wanted = {"pve": ("http://download.proxmox.com/debian/pve", "pve-no-subscription", str(key))}
    for name in ceph:
        wanted[name] = ("http://download.proxmox.com/debian/" + name, "no-subscription", str(key))
    if any(r[2] == "frr" for r in records):
        if not channel and len(trains) == 1:
            channel = next(iter(trains))
        require(channel and re.fullmatch(CHANNEL, channel),
                f"请核对 FRR 分支 {sorted(trains)}，可用 --frr-channel 指定。")
        wanted["frr"] = (FRR, channel, f"{KEY} {SIGNERS}")
    else:
        require(not channel, "未启用 FRR 官方源，无法使用 --frr-channel。")
    keep = set()
    for path, i, kind, f in records:
        url, component, signed = wanted[kind]
        if (kind not in keep and f["uris"].rstrip("/") == url and f.get("suites") == suite
                and f.get("components") == component and f.get("signed-by") == signed
                and (kind not in amd64_only or f.get("architectures", f.get("arch")) == "amd64")
                and not {"trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"} & f.keys()):
            keep.add(kind)
            continue
        part = chunks[path][i]
        print(f"停用 {path}  {f['uris']} {f.get('suites')} {f.get('components')}")
        if path.suffix == ".list":
            chunks[path][i] = "# pve-update: " + part
        else:
            part = re.sub(r"(?im)^Enabled:[^\n]*(?:\n|$)", "", part)
            chunks[path][i] = "Enabled: no\n" + part
    new = {p: "".join(parts).encode("utf-8", "surrogateescape") for p, parts in chunks.items()}
    for kind, (url, component, signed) in wanted.items():
        if kind in keep:
            print(f"保留 {kind}  {suite} {component}")
            continue
        print(f"配置 {kind}  {suite} {component}  →  {MANAGED}")
        extra = f"Types: deb\nURIs: {url}\nSuites: {suite}\nComponents: {component}\nSigned-By: {signed}\n"
        if kind in amd64_only:
            extra += "Architectures: amd64\n"
        prior = new.get(MANAGED, b"")
        new[MANAGED] = (prior.rstrip(b"\r\n") + b"\n\n" if prior else b"") + extra.encode()
    return old, {p: v for p, v in new.items() if old.get(p) != v}, wanted


def download_key():
    url = FRR + "/keys.gpg"
    print(f"刷新专用 FRR 密钥环  {url}")
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(1048577)
        require(response.geturl() == url and 0 < len(data) <= 1048576 and data[0] & 0x80,
                "FRR 密钥文件响应异常。")
    return data


def atomic(path, data, orig=None):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pve-update-", delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            if orig:
                os.fchown(tmp.fileno(), orig.st_uid, orig.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(orig.st_mode) if orig else 0o644)
            os.fsync(tmp.fileno())
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def apply(old, edits, wanted, suite):
    if "frr" in wanted:
        if KEY.exists():
            require(KEY.is_file() and not KEY.is_symlink(), f"请先检查 FRR 密钥环路径 {KEY}。")
            old[KEY] = KEY.read_bytes()
        try:
            data = download_key()
        except OSError as err:
            if not old.get(KEY):
                raise
            print(f"暂时无法获取新密钥环，将用现有专用密钥环验证 FRR 索引。{err}", file=sys.stderr)
            data = old[KEY]
        if old.get(KEY) != data:
            edits[KEY] = data
    info, changed = {}, []
    if edits:
        BACKUPS.mkdir(mode=0o755, parents=True, exist_ok=True)
        backup = Path(tempfile.mkdtemp(prefix=time.strftime("pve-update-%Y%m%d-%H%M%S-"), dir=BACKUPS))
        print(f"配置备份  {backup}  （新增文件见 NEW.txt）")
        with (backup / "NEW.txt").open("w") as added:
            for p in edits:
                require(not p.is_symlink(), f"{p} 为符号链接，已停止。")
                if p in old:
                    info[p] = p.stat()
                    dest = backup / p.relative_to("/")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, dest)
                else:
                    print(p, file=added)
    try:
        for p, data in edits.items():
            require((p.read_bytes() if p.exists() else None) == old.get(p), f"{p} 已被其他程序修改。")
            changed.append(p)
            atomic(p, data, info.get(p))
        print("[2/4] 刷新软件包索引并核对仓库签名")
        sp.run(["apt-get", "--error-on=any", "-o", "Acquire::Retries=2",
                "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30", "update"], check=True)
        indexes = output("apt-get", "indextargets", "--format", "$(URI)", "Created-By: Packages").splitlines()
        for kind, (url, comp, _) in wanted.items():
            prefix = f"{url}/dists/{suite}/{comp}/binary-amd64/Packages"
            hint = "，请核对原分支是否支持本机。如需改用稳定分支，可指定 --frr-channel frr-stable --keep-frr" if kind == "frr" else ""
            require(any(x.startswith(prefix) for x in indexes), f"缺少 {kind} 的 {suite}/{comp} 软件包索引{hint}。")
    except BaseException:
        for p in reversed(changed):
            try:
                current = p.read_bytes() if p.exists() and not p.is_symlink() else None
                if p.is_symlink() or current not in (old.get(p), edits[p]):
                    print(f"{p} 已被另一个进程修改，保留现场。请核对备份 {backup}。", file=sys.stderr)
                    continue
                if current == old.get(p):
                    continue
                if p in old:
                    atomic(p, old[p], info[p])
                else:
                    p.unlink(missing_ok=True)
                print(f"已恢复本次变更  {p}", file=sys.stderr)
            except OSError as err:
                print(f"手动恢复 {p} 时请使用 {backup}，自动还原失败  {err}", file=sys.stderr)
        raise


def upgrade(args, work):
    apt = ["apt-get", "--no-remove", "-o", "DPkg::Lock::Timeout=60"]
    if args.keep_frr:
        # 单次 APT 首选项，不改变 dpkg 的 hold 标记。
        prefs = APT / "preferences"
        temp = Path(work) / "preferences"
        pins = []
        listing = output("dpkg-query", "-W", "-f=${Package} ${db:Status-Status} ${Version}\\n")
        for line in listing.splitlines():
            fields = line.split()
            if len(fields) < 2 or fields[1] != "installed":
                continue
            name, state, version = fields
            if name == "frr" or name.startswith("frr-"):
                pins.append(f"Package: {name}\nPin: version {version}\nPin-Priority: 1000\n\n")
                pins.append(f"Package: {name}\nPin: version *\nPin-Priority: -1\n\n")
                print(f"本次保留  {name} {version}")
        temp.write_bytes("".join(pins).encode() + (prefs.read_bytes() if prefs.is_file() else b""))
        apt += ["-o", f"Dir::Etc::preferences={temp}"]
    print("[3/4] 模拟完整升级，检查是否需要卸载软件包")
    result = sp.run(apt + ["-s", "dist-upgrade"], stdout=sp.PIPE, text=True)
    actions = result.stdout.splitlines()
    removals = [x for x in actions if x.startswith(("Remv ", "Purg "))]
    if result.returncode or removals or args.repos_only:
        print(result.stdout, end="")
    require(not result.returncode and not removals,
            "模拟失败或涉及卸载，未安装任何包。请检查上面的 APT 信息。")
    frr = [x for x in actions if re.match(r"^(Inst|Conf) frr(?:[: -]|$)", x)]
    if frr:
        print("以下变更可能引发 FRR 重启和 BGP 会话中断。")
        print("\n".join(frr))
        require(not args.keep_frr, "无法保留 FRR 版本，已停止。")
    if args.repos_only:
        print("[4/4] 源和索引已更新，以上为模拟结果，未安装软件包。")
        return
    if args.yes:
        apt += ["-y", "-o", "Dpkg::Options::=--force-confold"]
        os.environ.update(DEBIAN_FRONTEND="noninteractive", APT_LISTCHANGES_FRONTEND="none")
    else:
        require(sys.stdin.isatty(), "交互升级需要终端，请从终端执行或使用 --repos-only。")
        apt += ["-o", "APT::Get::Assume-Yes=false"]
    print("[4/4] 安装更新并检查依赖。软件包可能重启服务。")
    sp.run(apt + ["dist-upgrade"], check=True)
    sp.run(["apt-get", "check"], check=True)
    audit = output("dpkg", "--audit")
    require(not audit, "升级后 dpkg 检查发现异常。\n" + audit)
    print("APT 升级完成，未自动重启主机。当前内核", platform.release())
    if Path("/run/reboot-required").exists() or any(re.match(r"Inst (proxmox|pve)-kernel-\d", x) for x in actions):
        print("检测到重启标记或新内核，请在维护窗口安排重启。")


def options():
    parser = argparse.ArgumentParser(
        prog="pve-update.sh", allow_abbrev=False,
        description="PVE 8 / 9 同版本更新。默认启用非订阅源，暂缓 FRR 更新，由 APT 交互确认安装。",
        epilog="管道调用示例  curl -fsSL URL | bash -s -- -y")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + VERSION)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="仅预览源配置，不联网、不写入")
    mode.add_argument("--repos-only", action="store_true", help="备份、修复源、刷新索引并模拟升级，不安装包")
    mode.add_argument("-y", "--yes", action="store_true", help="自动确认升级，dpkg 配置冲突时保留本机版本")
    policy = parser.add_mutually_exclusive_group()
    policy.add_argument("--keep-frr", dest="keep_frr", action="store_true", help="保留已安装的 frr 及 frr-* 版本（默认）")
    policy.add_argument("--upgrade-frr", dest="keep_frr", action="store_false", help="允许更新 FRR，可能中断 BGP")
    parser.set_defaults(keep_frr=True)
    parser.add_argument("--frr-channel", metavar="BRANCH", help="显式选择已启用的 FRR 官方源分支，如 frr-stable")
    return parser.parse_args()


def main():
    args = options()
    require(os.geteuid() == 0, "请在 Proxmox VE 宿主机以 root 执行。")
    prepare_stdin(args)
    mode = "预览配置" if args.dry_run else "只修复源" if args.repos_only else "自动升级" if args.yes else "交互升级"
    policy = "保留 FRR 版本" if args.keep_frr else "允许升级 FRR（可能中断 BGP）"
    print(f"pve-update {VERSION}  |  {mode}  |  {policy}")
    with contextlib.ExitStack() as stack:
        if not args.dry_run:
            lock = stack.enter_context(LOCK.open("a"))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as err:
                raise RuntimeError("已有另一个 pve-update 进程正在执行。") from err
        suite, key = detect()
        old, edits, wanted = plan(suite, key, args.frr_channel)
        if args.dry_run:
            if "frr" in wanted:
                print(f"将通过官方 HTTPS 刷新 FRR 独立密钥环  {KEY}")
            print("仅预览源配置，未下载索引、写入配置或安装软件包。")
            return
        audit = output("dpkg", "--audit")
        require(not audit or args.repos_only, "dpkg 有未完成的操作，尚未修改源。可用 --repos-only 单独修复源。\n" + audit)
        apply(old, edits, wanted, suite)
        require(not audit, "源和索引已修复。请先处理 dpkg 异常，已跳过模拟升级。\n" + audit)
        with tempfile.TemporaryDirectory(prefix="pve-update-", dir="/run") as work:
            upgrade(args, work)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except sp.CalledProcessError as err:
        print(f"命令执行失败（退出码 {err.returncode}）  {' '.join(err.cmd)}", file=sys.stderr)
        sys.exit(err.returncode if err.returncode > 0 else 1)
    except (OSError, ValueError, RuntimeError) as err:
        sys.exit(f"已停止。{err}")
PY
}
