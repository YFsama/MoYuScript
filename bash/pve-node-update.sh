#!/bin/sh
# Inventory: bash pve-node-update.sh --inventory [--all] [--redact] [--json]
# BMC only: bash pve-node-update.sh --ipmi [--ipmi-channel 1]
# These two modes are read-only, also on Linux without PVE. Full output includes
# serial numbers, MACs and network addresses. Protect raw reports accordingly.
# PVE node updater + bare-metal inventory, 2026-12-25. Single host only. No reboot or guest power actions.
# Check: bash pve-node-update.sh      Plan: bash pve-node-update.sh --plan
# Versions: bash pve-node-update.sh --versions
# --update automatically installs missing local inventory utilities after FRR backup.
# --no-install-tools opts out. No implicit FRR, Ceph, ZFS or firmware installation.
# Execute in the maintenance window: bash pve-node-update.sh --update
# Re-check after reboot: bash pve-node-update.sh --verify
# FRR backups, package log and ledger are root-only in /var/lib/pve-node-update/.
# No edits to repositories. Package scripts may restart FRR and other services.
# https://manpages.debian.org/trixie/apt/apt-get.8.en.html
# https://docs.frrouting.org/en/latest/vtysh.html
# https://manpages.debian.org/trixie/ipmitool/ipmitool.1.en.html
# PSA-2026-00136-1 / PSA-2026-00148-1
# https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/page-7
# https://github.com/proxmox/pve-qemu/blob/master/debian/changelog (11.1.3-7)
# https://forum.proxmox.com/threads/cve-2026-137688-any-eta-for-a-patched-pve-qemu-kvm-package.188223/page-2
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [ ! -x /usr/bin/python3 ]; then
    echo "需要 /usr/bin/python3（建议 Python 3.9 或以上，仅用标准库）。" >&2
    exit 2
fi
exec /usr/bin/python3 -I -B -X utf8 - "$@" <<'PVE_AUDIT_PY'
import argparse
import bz2
import gzip
import lzma
import collections
import datetime
import functools
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

MANAGER = 'pve-manager'
API = 'libpve-network-api-perl'
NET = 'libpve-network-perl'
KVM = 'pve-qemu-kvm'
TARGET = {API: '1.6.16', NET: '1.6.16', KVM: '11.1.3-7'}
INITIAL = '11.1.3-5'
PROC = Path('/proc')
RUN = Path('/run')
PVE = Path('/etc/pve')
BIN = Path('/usr/bin')
PERL = Path('/usr/share/perl5/PVE')
ENV = dict(os.environ, LC_ALL='C', LANG='C', LANGUAGE='C', TERM='dumb',
           PATH='/usr/sbin:/usr/bin:/sbin:/bin', SYSTEMD_PAGER='cat')
for k in ('DPKG_ROOT', 'DPKG_ADMINDIR', 'APT_CONFIG', 'PERL5OPT', 'PERL5LIB'):
    ENV.pop(k, None)

def command(args, timeout=30):
    """Never pass arguments through a shell or print potentially sensitive stderr."""
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=ENV,
                           text=True, encoding='utf-8', errors='replace', check=False)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 125, ''

@functools.lru_cache(maxsize=None)
def compare(a, op, b):
    rc, _ = command(['dpkg', '--compare-versions', a, op, b])
    if rc not in (0, 1):
        raise ValueError('dpkg 版本比较失败')
    return rc == 0

def classify(name, value, supported):
    if not supported or not value:
        return 'UNKNOWN'
    # Do not infer patch support from epochs, local builds or other distro suffixes.
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-\d+)?(?:~[A-Za-z0-9.]+)?', value):
        return 'UNKNOWN'
    if compare(value, 'ge', TARGET[name]):
        return 'FIXED'
    if name == KVM and compare(value, 'ge', INITIAL):
        return 'PARTIAL'
    return 'BELOW'

def packages():
    fmt = r'${Package}\t${Status}\t${Version}\n'
    rc, out = command(['dpkg-query', '-W', '-f=' + fmt, MANAGER, *TARGET])
    if rc not in (0, 1):
        raise ValueError('无法读取 dpkg 数据库')
    result = {}
    for row in out.splitlines():
        name, state, version = row.split('\t')
        result[name] = dict(version=version, dpkg=state,
                            configured=state.endswith(' ok installed'),
                            held=state.startswith('hold '))
    for name in [MANAGER, *TARGET]:
        result.setdefault(name, dict(version=None, dpkg='absent', configured=False, held=False))
    return result

def policy():
    # APT considers the installed version a candidate even if no repo is present.
    rc, out = command(['apt-cache', '-o', 'Dir::Cache::pkgcache=',
                       '-o', 'Dir::Cache::srcpkgcache=', 'policy', *TARGET], timeout=90)
    rows = {name: dict(candidate=None, repo_seen=False) for name in TARGET}
    cur = None
    for line in out.splitlines():
        if line and not line[0].isspace():
            cur = rows.get(line.split(':', 1)[0])
        elif cur is not None:
            m = re.match(r'\s+Candidate:\s+(\S+)', line)
            if m and m[1] != '(none)':
                cur['candidate'] = m[1]
            if re.match(r'\s+-?\d+\s+\S+', line) and '/var/lib/dpkg/status' not in line:
                cur['repo_seen'] = True
    return rc, rows

def describe_packages(snapshot, supported, report):
    rc, candidates = policy()
    if rc:
        report['issues'].append('apt-cache policy 读取失败，候选版本不确定。')
    details = {}
    for name, target in TARGET.items():
        item = {**snapshot[name], **candidates[name], 'target': target}
        version = item['version']
        if not item['configured']:
            item['state'] = 'INCOMPLETE' if version else 'MISSING'
        else:
            item['state'] = classify(name, version, supported)
        new = item['candidate']
        item['candidate_state'] = classify(name, new, supported)
        item['newer_candidate'] = compare(new, 'gt', version) if new and version else None
        details[name] = item
    return details

# Discover the actual package paths (kvm is normally a symlink). Use dpkg's file
# checksum for package consistency only, not as a signature or root compromise test.
def package_files():
    rc, out = command(['dpkg-query', '-L', KVM])
    if rc:
        return {}
    files = {}
    for line in out.splitlines():
        p = Path(line)
        if p.parent == BIN and re.fullmatch(r'(kvm|qemu-system-[\w+-]+)', p.name):
            try:
                files[p.resolve(strict=True)] = None
            except (OSError, RuntimeError):
                pass
    rc, sums = command(['dpkg-query', '--control-show', KVM, 'md5sums'])
    if not rc:
        for row in sums.splitlines():
            parts = row.split(None, 1)
            if len(parts) == 2:
                p = Path('/') / parts[1].lstrip('*')
                if p in files:
                    files[p] = parts[0].lower()
    return files

MARK = re.compile(rb'pve-qemu-kvm_([0-9][0-9A-Za-z.:+~-]{1,80})(?=[\x00\s)"\]])')
def identity(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns

class Binaries:
    """Read each distinct executable once, even with hundreds of VM processes."""
    def __init__(self, pkg):
        self.pkg = pkg
        self.files = package_files()
        self.images = {}
        self.disk = {}

    def inspect(self, path):
        # Read the ELF file, never execute /proc/PID/exe or inspect guest RAM.
        with path.open('rb') as f:
            s = os.fstat(f.fileno())
            key = identity(s)
            if key in self.images:
                return self.images[key]
            if not stat.S_ISREG(s.st_mode) or not (4 < s.st_size <= 512 * 1024**2):
                raise ValueError('异常的 QEMU 文件类型或大小')
            if f.read(4) != b'\x7fELF':
                raise ValueError('非 ELF 文件')
            f.seek(0)
            tags, tail = set(), b''
            h = hashlib.md5(usedforsecurity=False)
            while True:
                data = f.read(1024 * 1024)
                if not data:
                    break
                h.update(data)
                block = tail + data
                tags.update(MARK.findall(block))
                tail = block[-128:]
            if identity(os.fstat(f.fileno())) != key or len(tags) > 1:
                raise ValueError('文件变化或存在多个版本标记')
            version = next(iter(tags)).decode('ascii') if tags else None
            self.images[key] = key, version, h.hexdigest()
            return self.images[key]

    def on_disk(self, path):
        if path not in self.files or not self.pkg['configured']:
            raise ValueError('不能确认磁盘文件所属软件包或安装未完成')
        if path not in self.disk:
            image = self.inspect(path)
            _, tag, digest = image
            expected = self.files[path]
            if expected and expected != digest:
                raise ValueError('磁盘文件与 dpkg 校验值不符')
            if (tag and tag != self.pkg['version']) or (not tag and not expected):
                raise ValueError('磁盘文件版本与 dpkg 不符或无版本依据')
            self.disk[path] = image
        return self.disk[path]

    def main_path(self):
        for name in ('kvm', 'qemu-system-x86_64'):
            p = BIN / name
            if p.is_symlink() or p.exists():
                return p.resolve(strict=True)
        raise ValueError('未找到本机 QEMU 可执行文件')

    def verify_snapshot(self, main):
        return main == self.main_path() and all(
            identity(p.stat()) == img[0] for p, img in self.disk.items())

    def running(self, proc):
        link = os.readlink(proc / 'exe')
        deleted = link.endswith(' (deleted)')
        path = Path(link.removesuffix(' (deleted)'))
        if path not in self.files:
            raise ValueError('进程路径不属于本机 pve-qemu-kvm，需核实')
        disk_key, _, disk_hash = self.on_disk(path)
        key, tag, digest = self.inspect(proc / 'exe')
        if key == disk_key:
            return self.pkg['version'], 'CURRENT', deleted
        if digest == disk_hash:
            return self.pkg['version'], 'IDENTICAL_COPY', deleted
        if not tag or tag == self.pkg['version']:
            return None, 'DIFFERENT', deleted
        return tag, 'DIFFERENT', deleted

def inventory(issues):
    # qm list is node-local. Read PID files as a second source, including paused VMs.
    rc, out = command(['qm', 'list'], timeout=120)
    live, stopped, conflicts = {}, set(), set()
    if rc:
        issues.append('qm list 失败或超时，仅能核对可见 PID 文件，不能确认全覆盖。')
    for line in out.splitlines():
        cols = line.split()
        if not cols or cols[0] == 'VMID':
            continue
        if len(cols) < 5 or not (cols[0].isdigit() and cols[-1].isdigit()):
            issues.append('qm list 中有无法识别的行，需核实本机 VM 清单。')
            continue
        vmid, pid, status = int(cols[0]), int(cols[-1]), cols[-4]
        if pid > 0:
            live[vmid] = pid
        elif status in ('stopped', 'suspended'):
            stopped.add(vmid)
        else:
            live[vmid] = 0
    try:
        entries = list((RUN / 'qemu-server').glob('*.pid'))
    except OSError:
        entries = []
        issues.append('无法读取 /run/qemu-server。')
    for entry in entries:
        if not entry.stem.isdigit():
            continue
        vmid = int(entry.stem)
        try:
            pid = int(entry.read_text().strip())
            if pid <= 0 or not (PROC / str(pid)).is_dir():
                continue
        except (ValueError, OSError):
            issues.append('VM %d 的 PID 文件无法读取，建议重查。' % vmid)
            continue
        if (vmid in live and live[vmid] != pid) or vmid in stopped:
            conflicts.add(vmid)
        elif vmid not in live and not rc:
            issues.append('VM %d 只出现在 PID 文件中，需排查迁移或清单变化。' % vmid)
        stopped.discard(vmid)
        live.setdefault(vmid, pid)
    return live, len(stopped), conflicts

def birth(proc):
    # The comm field can contain spaces and parentheses. Field 22 is starttime.
    return int((proc / 'stat').read_bytes().rsplit(b')', 1)[1].split()[19])

def vhost(proc, argv):
    error = False
    try:
        for fd in (proc / 'fd').iterdir():
            try:
                if os.readlink(fd).removesuffix(' (deleted)') == '/dev/vhost-net':
                    return 'OPEN'
            except FileNotFoundError:
                continue
            except OSError:
                error = True
    except OSError:
        error = True
    if any(re.search(rb'(?:^|,)vhost=(?:1|on|yes|true)(?:,|$)', a) for a in argv):
        return 'CONFIGURED'
    return 'UNKNOWN' if error else 'NOT_SEEN'

def check_vm(vmid, pid, conflict, binaries, supported):
    result = dict(vmid=vmid, pid=pid, devices=[], vhost='UNKNOWN', running_version=None,
                  image='UNKNOWN', deleted=None, state='UNKNOWN', action='REVIEW', note='')
    if conflict or not pid:
        result['note'] = 'PID 不一致或缺失，等待迁移/启停结束后复查'
        return result
    proc = PROC / str(pid)
    try:
        start = birth(proc)
        argv = (proc / 'cmdline').read_bytes().split(b'\0')
        ids = [argv[i+1] for i, arg in enumerate(argv[:-1]) if arg == b'-id']
        if ids != [str(vmid).encode('ascii')]:
            raise ValueError('进程 -id 与 VMID 不匹配')
        result['vhost'] = vhost(proc, argv)
        for i, arg in enumerate(argv[:-1]):
            if arg not in (b'-device', b'--device'):
                continue
            device = argv[i+1]
            if re.search(rb'(^|")e1000e(?:,|"|$)', device):
                result['devices'].append('e1000e')
            if re.search(rb'(^|")(?:qemu-|nec-usb-)?xhci(?:,|"|$)', device):
                result['devices'].append('xhci')
        result['devices'] = sorted(set(result['devices']))
        before = identity((proc / 'exe').stat())
        version, image, deleted = binaries.running(proc)
        if birth(proc) != start or identity((proc / 'exe').stat()) != before:
            raise ValueError('检查期间进程发生变化')
        result.update(running_version=version, image=image, deleted=deleted)
        result['state'] = classify(KVM, version, supported)
        if result['state'] == 'FIXED':
            result['action'] = 'OK'
        elif result['state'] in ('BELOW', 'PARTIAL'):
            if binaries.pkg['state'] == 'FIXED':
                result['action'] = 'RESTART'
            elif binaries.pkg['state'] in ('BELOW', 'PARTIAL'):
                result['action'] = 'UPGRADE_FIRST'
            else:
                result['note'] = '先核实本机的 QEMU 包'
        elif not supported:
            result['note'] = '当前 PVE 分支无适用判定线'
        elif image == 'DIFFERENT':
            result['note'] = '进程与磁盘文件不同，无法确认旧版修订号'
        else:
            result['note'] = '无法认定该构建的补丁状态'
    except (OSError, IndexError, RuntimeError) as e:
        result['note'] = '进程已退出、无权读取或采集失败 (%s)' % type(e).__name__
    except ValueError as e:
        result['note'] = str(e)
    return result

def subnets(issues):
    # Only validate header structure. Never execute, interpolate or log config content.
    info = {'headers': 0, 'review_lines': [], 'status': 'UNKNOWN'}
    try:
        if not (PVE / 'local').is_dir():
            issues.append('未确认 /etc/pve/local，检查 pmxcfs 是否正常挂载。')
            return info
        with (PVE / 'sdn/subnets.cfg').open('r', encoding='utf-8', errors='replace') as f:
            for num, raw in enumerate(f, 1):
                line = raw.strip()
                if not re.match(r'^subnet\s*:', line):
                    continue
                info['headers'] += 1
                m = re.fullmatch(r'subnet:\s+([A-Za-z][A-Za-z0-9]{1,7})-([0-9A-Fa-f:.]+)-([0-9]{1,3})', line)
                try:
                    if not m:
                        raise ValueError
                    ipaddress.ip_network(m[2] + '/' + m[3], strict=True)
                except ValueError:
                    info['review_lines'].append(num)
        info['status'] = 'REVIEW' if info['review_lines'] else 'READ'
        if info['review_lines']:
            issues.append('SDN 子网标题有异常。先人工检查 subnets.cfg，核实前不要 Apply。')
    except FileNotFoundError:
        info['status'] = 'ABSENT'
    except OSError:
        issues.append('未能读取 /etc/pve/sdn/subnets.cfg。')
    return info

def service_hints():
    # The master PID can survive a reload. Timing is a hint, never proof about Perl code.
    result = {name: 'UNKNOWN' for name in ('pvedaemon', 'pveproxy')}
    try:
        btime = int(next(x.split()[1] for x in (PROC / 'stat').read_text().splitlines()
                         if x.startswith('btime ')))
        hz = os.sysconf('SC_CLK_TCK')
        updated = max((PERL / rel).stat().st_ctime for rel in (
            'API2/Network/SDN/Subnets.pm', 'Network/SDN/Subnets.pm'))
    except (OSError, ValueError, StopIteration):
        return result
    for name in result:
        rc, out = command(['systemctl', 'show', '-p', 'MainPID', '--value', name], timeout=5)
        if rc or not out.strip().isdigit() or not int(out):
            continue
        try:
            started = btime + birth(PROC / out.strip()) / hz
            result[name] = 'PREDATES' if started + 2 < updated else 'NOT_EARLIER'
        except (OSError, ValueError, IndexError):
            pass
    return result

# Host maintenance is evaluated separately from the running QEMU binaries.
# Debian Policy 9.12 /run/reboot-required{,.pkgs}. A missing marker proves nothing.
# https://www.debian.org/doc/debian-policy/ch-opersys.html#signaling-that-a-reboot-is-required
# https://github.com/proxmox/pve-kernel/blob/master/debian/changelog
# PVE PSAs, pages 4-6 of the forum thread above. Only cross a fixed-version
# boundary on the SAME official kernel branch. This list is deliberately partial.
KERNEL_FIXES = {
    '6.8': [('6.8.12-41', 'CVE-2026-64564', '00037'), ('6.8.12-41', 'CVE-2026-68480', '00038')],
    '7.0': [('7.0.14-10', 'CVE-2026-64564', '00037'), ('7.0.14-11', 'CVE-2026-68480', '00038'),
            ('7.0.14-24', 'CVE-2026-99999', '00068'), ('7.0.14-25', 'CVE-2026-98432', '00080'),
            ('7.0.14-30', 'CVE-2026-99362', '00103')],
    '7.3': [('7.3.3-1', 'CVE-2026-99362', '00103')],
}
# Red Hat CNA timeline / CVE List v5 cveMetadata.datePublished.
# https://access.redhat.com/security/cve/CVE-2026-137688
VHOST_CVE = 'CVE-2026-137688'
QEMU_FIXES = {VHOST_CVE: ('vhost-net', TARGET[KVM]),
              'CVE-2026-144214': ('e1000e / PCI', '11.1.3-6'),
              'CVE-2026-132203': ('xHCI', '11.1.3-6')}
TIMELINE = dict(reported_to_red_hat='2026-11-25', public_date='2026-12-22',
                cve_published='2026-12-22T09:29:46.198Z',
                proxmox_advisory='PSA-2026-00148-1', advisory_date='2026-12-23',
                initial_fix=INITIAL, complete_baseline=TARGET[KVM])
LOG = Path('/var/log')
DOC = Path('/usr/share/doc')
BOOT = Path('/boot')
KCONF = Path('/etc/kernel')
DPKG_STATUS = Path('/var/lib/dpkg/status')
PKG_RE = re.compile(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?')
VER_RE = re.compile(r'[0-9][a-zA-Z0-9.+:~-]*')
PVE_IMAGE = re.compile(r'(?:proxmox|pve)-kernel-(\d+\.\d+\.\d+-\d+(?:-bpo\d+)?-pve)(?:-signed)?')
DEB_IMAGE = re.compile(r'linux-image-(\d+\.\d+\.\d+[\w.+-]*?)(?:-unsigned)?')
MICRO = ('intel-microcode', 'amd64-microcode')
CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
HEADER = re.compile(r'^([a-z0-9][a-z0-9+.-]+) \(([^)]+)\)\s+[^;]+;')
LOG_RE = re.compile(r'^dpkg\.log(?:\.(\d+)(?:\.(?:gz|xz|bz2))?)?$')
LIMIT = 32 * 1024 * 1024

def local_time(ts):
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts).astimezone().isoformat(timespec='seconds')

def boot_time():
    try:
        for line in (PROC / 'stat').read_text().splitlines():
            if line.startswith('btime '):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None

def file_stamp(p):
    try:
        return identity(p.stat())
    except FileNotFoundError:
        return None

def text_lines(path):
    # Bound the decompressed input and refuse non-regular files.
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError('not a regular file')
    opener = {'.gz': gzip.open, '.xz': lzma.open, '.bz2': bz2.open}.get(path.suffix, open)
    with opener(path, 'rb') as source:
        left = LIMIT
        while left > 0:
            line = source.readline(min(left, 131072))
            if not line:
                return
            left -= len(line)
            yield line.decode('utf-8', 'replace').rstrip('\n')
        raise OSError('file size limit')

def installed_packages():
    fmt = r'${Package}\t${Architecture}\t${Status}\t${Version}\t${source:Package}\t${source:Version}\n'
    rc, output = command(['dpkg-query', '-W', '-f=' + fmt])
    if rc:
        raise ValueError('无法查询宿主机包版本')
    result = {}
    for row in output.splitlines():
        name, arch, state, ver, src, sver = row.split('\t')
        if not state.endswith(' ok installed'):
            continue
        result[name + ':' + arch] = dict(name=name, arch=arch, version=ver,
                                         source=src or name, source_version=sver or ver)
    return result

def lookup(db, ref):
    if ':' in ref:
        return db.get(ref)
    choices = [p for p in db.values() if p['name'] == ref]
    return choices[0] if len(choices) == 1 else None

def dpkg_events(start, notes):
    # Parse rotated dpkg logs from this boot. A missing log cannot establish an
    # old version. Do not infer pre-upgrade versions by subtracting a revision.
    events = collections.defaultdict(list)
    if not start:
        notes.append('无法取得本次启动时间，跳过按启动时间筛选的 dpkg 记录。')
        return events
    files = []
    for p in LOG.glob('dpkg.log*'):
        match = LOG_RE.fullmatch(p.name)
        if match:
            files.append((int(match[1] or '0'), p))
    for n, path in reversed(sorted(files)[:24]):
        try:
            if n and path.stat().st_mtime < start - 86400:
                continue
            for line in text_lines(path):
                fields = line.split()
                if len(fields) != 6 or fields[2] not in ('upgrade', 'install'):
                    continue
                date, hour, op, name, old, new = fields
                if not PKG_RE.fullmatch(name) or not VER_RE.fullmatch(new):
                    continue
                try:
                    ts = datetime.datetime.fromisoformat(date+'T'+hour).timestamp()
                except (ValueError, OverflowError, OSError):
                    continue
                if ts >= start:
                    events[name].append((ts, old if VER_RE.fullmatch(old) else None, new, path.name))
        except (OSError, EOFError, lzma.LZMAError):
            notes.append(path.name + ' 读取不完整，历史版本可能缺失。')
    if not files:
        notes.append('未找到 dpkg.log，无法还原本次启动后的更新历史。')
    return events

def history(item, events):
    name = item['name']
    seq = sorted(events.get(name + ':' + item['arch'], []) + events.get(name, []),
                 key=lambda e: e[0])
    if not seq or seq[-1][2] != item['version']:
        return []
    return seq

def previous_version(seq):
    if not seq or not seq[0][1]:
        return None
    cursor = seq[0][1]
    for _, old, new, _ in seq:
        if cursor != old or compare(new, 'lt', old):
            return None
        cursor = new
    return seq[0][1] if seq[0][1] != cursor else None

def image_release(name):
    m = PVE_IMAGE.fullmatch(name) or DEB_IMAGE.fullmatch(name)
    return m[1] if m else None

def family(rel):
    if not rel:
        return None
    line = '.'.join(rel.split('.')[:2])
    if rel.endswith('-pve'):
        return 'pve-' + line + ('-bpo' if '-bpo' in rel else '')
    return 'debian-' + line + '-' + rel.split('-')[-1]

def cves_in(text):
    found = set(x.upper() for x in CVE_RE.findall(text))
    # Expand only short, explicit, same-year ranges in a single release entry.
    for year, a, y, b in re.findall(
            r'\bCVE-(\d{4})-(\d{4,})\s+(?:through|to)\s+CVE-(\d{4})-(\d{4,})\b', text, re.I):
        if year == y and len(a) == len(b) <= 9 and 0 < int(b) - int(a) <= 100:
            found.update('CVE-%s-%0*d' % (year, len(a), i) for i in range(int(a)+1, int(b)))
    return sorted(found)

def read_changes(path, names, lower, upper, coverage=None):
    # Require an exact source release header at the upper boundary. With no
    # reliable lower bound only this one version is relevant. Never grep history.
    current, body, entries = None, [], []
    matched = False
    for line in text_lines(path):
        m = HEADER.match(line)
        if not m:
            if current:
                body.append(line)
            continue
        if current:
            entries.append((current, cves_in('\n'.join(body))))
            body = []
            if not lower:
                return entries
        current = None
        src, ver = m.groups()
        if not VER_RE.fullmatch(ver) or src not in names:
            if matched:
                return entries
            continue
        if not matched:
            if ver != upper:
                continue
            matched = True
        if lower and compare(ver, 'le', lower):
            if coverage is not None:
                coverage['lower_seen'] = (ver == lower)
            return entries
        if ver == upper or (lower and compare(ver, 'lt', upper)):
            current = ver
    if current:
        entries.append((current, cves_in('\n'.join(body))))
    return entries

def related_cves(pkg, old, rel, running, notes):
    ver = pkg['source_version']
    names = list(dict.fromkeys((pkg['name'], pkg['source'])))
    if rel and rel.endswith('-pve'):
        series = '.'.join(rel.split('.')[:2])
        names.extend(['proxmox-kernel-' + series, 'pve-kernel-' + series,
                      'proxmox-kernel-' + rel, 'proxmox-kernel-' + rel + '-signed'])
    paths = [pkg['name'] + ':' + pkg['arch'], *names]
    if old and (not VER_RE.fullmatch(old) or not compare(old, 'lt', ver)):
        old = None
    data = dict(from_exclusive=old, to_inclusive=ver,
                scope='DELTA' if old else 'EXACT_VERSION_ONLY',
                changelog=None, releases_checked=0, lower_seen=False if old else None,
                mentions=[], advisories=[])
    best = []
    seen = set()
    for directory in dict.fromkeys(paths):
        if not PKG_RE.fullmatch(directory):
            continue
        for leaf in ('changelog.Debian', 'changelog'):
            for suffix in ('.gz', '', '.xz', '.bz2'):
                p = DOC / directory / (leaf + suffix)
                try:
                    fkey = file_stamp(p)
                    if not fkey or fkey in seen:
                        continue
                    seen.add(fkey)
                    coverage = {}
                    entries = read_changes(p, names, old, ver, coverage)
                    if len(entries) > len(best) or (len(entries) == len(best) and
                            sum(len(v) for _, v in entries) > sum(len(v) for _, v in best)):
                        best = entries
                        data['changelog'] = str(p)
                        if old:
                            data['lower_seen'] = coverage.get('lower_seen', False)
                except (OSError, EOFError, lzma.LZMAError):
                    notes.append('无法完整读取 ' + str(p))
    data['releases_checked'] = len(best)
    data['mentions'] = [dict(version=v, cves=ids) for v, ids in best if ids]
    if rel and rel.endswith('-pve') and family(rel) == family(running) and '-bpo' not in rel:
        low, high = running.removesuffix('-pve'), rel.removesuffix('-pve')
        for fix, cve, number in KERNEL_FIXES.get(series, ()):
            if compare(low, 'lt', fix) and compare(high, 'ge', fix):
                data['advisories'].append(dict(cve=cve, fixed=fix+'-pve',
                                               psa='PSA-2026-'+number+'-1'))
    data['cves'] = sorted({c for _, ids in best for c in ids} |
                          {i['cve'] for i in data['advisories']})
    return data

def markers(notes):
    path = RUN / 'reboot-required'
    names = RUN / 'reboot-required.pkgs'
    observed = file_stamp(path)
    pkgs = []
    try:
        for raw in text_lines(names):
            name = raw.strip()
            if not name:
                continue
            if PKG_RE.fullmatch(name) and len(name) <= 180:
                if name not in pkgs:
                    pkgs.append(name)
            else:
                notes.append('reboot-required.pkgs 有无法识别的行，已忽略原文。')
    except FileNotFoundError:
        pass
    except OSError:
        notes.append('无法读取 /run/reboot-required.pkgs。')
    if observed and not pkgs:
        notes.append('系统已请求重启，但未登记可识别的包名。无法从标记推断 CVE。')
    elif pkgs and not observed:
        notes.append('仅有 .pkgs 文件，缺少主标记，不能认定系统仍要求重启。')
    return (observed[3] / 1e9 if observed else None), pkgs

def pins(notes):
    result = {}
    for kind, name in [('persistent', 'proxmox-boot-pin'), ('next', 'next-boot-pin')]:
        try:
            value = (KCONF / name).read_text().strip()
            if re.fullmatch(r'[0-9][a-zA-Z0-9.+_~-]{0,120}', value):
                result[kind] = value
            else:
                notes.append('无法解析 ' + name + '，请检查引导配置。')
        except FileNotFoundError:
            pass
        except OSError:
            notes.append('无法读取 ' + name + '。')
    return result

def kernel_build():
    try:
        text = (PROC / 'version').read_text()
        m = re.search(r'\b(?:PMX|PVE|Debian) (\d+[\w.+:~-]*)\s', text)
        if m and VER_RE.fullmatch(m[1]):
            return m[1]
    except OSError:
        pass
    return None

def host_probe():
    notes, records, review = [], [], []
    artifacts = [DPKG_STATUS, RUN/'reboot-required', RUN/'reboot-required.pkgs',
                 KCONF/'proxmox-boot-pin', KCONF/'next-boot-pin']
    before = [file_stamp(p) for p in artifacts]
    ts, listed = markers(notes)
    requested = ts is not None
    start = boot_time()
    db = installed_packages()
    events = dpkg_events(start, notes)
    running = os.uname().release
    build = kernel_build()
    pinned = pins(notes)
    chosen = pinned.get('next') or pinned.get('persistent')
    kernels = []
    for ref, item in db.items():
        rel = image_release(item['name'])
        if rel:
            kernels.append(dict(release=rel, package=ref, version=item['version'],
                                image_present=(BOOT / ('vmlinuz-' + rel)).is_file(),
                                same_series=family(rel) == family(running)))
    present = [k for k in kernels if k['image_present']]
    active = next((k for k in kernels if k['release'] == running), None)
    if not present:
        review.append('未找到对应 /boot/vmlinuz 的已安装内核包，无法核实引导镜像。')
    if chosen and not any(k['release'] == chosen for k in present):
        review.append('固定启动内核未匹配到已安装镜像，请先核对引导配置。')
    newer, alternate = None, []
    for k in kernels:
        rel = k['release']
        if not compare(rel, 'gt', running):
            continue
        if not k['image_present']:
            review.append('新内核包缺少 /boot/vmlinuz-' + rel + '，需核实挂载和安装状态。')
            continue
        if not k['same_series']:
            alternate.append(rel)
        elif not newer or compare(rel, 'gt', newer['release']):
            newer = k
    if active:
        seq = history(db[active['package']], events)
        if not build:
            build = previous_version(seq) if seq else db[active['package']]['source_version']
        if (build and active['image_present'] and compare(active['version'], 'gt', build)
                and not newer and seq):
            newer = active
            notes.append('运行与安装的内核名称相同，但软件包构建版本有变化。')
    if not build and not active and re.fullmatch(r'\d+\.\d+\.\d+-\d+-pve', running):
        build = running.removesuffix('-pve')
    if newer and chosen and chosen != newer['release']:
        review.append('固定启动项与同系列较新内核不同，直接重启可能仍加载旧内核。')
    if alternate:
        notes.append('另有不同系列的内核，仅供核对，不据此认定必须重启。')
    if not active and present:
        notes.append('运行内核不在已安装包中，重启前请确认实际引导目标。')
        if not newer:
            review.append('需确认当前内核与引导盘上的内核选择。')
    if requested and not listed:
        review.append('重启请求来源未确认。')
    if listed and not requested:
        review.append('需核实孤立的重启包清单。')

    def add(ref, origin):
        pkg = lookup(db, ref)
        # Kernel hooks may record the unsigned fallback even for a signed image.
        name = ref.split(':')[0]
        if not pkg and PVE_IMAGE.fullmatch(name):
            alt = name.removesuffix('-signed') if name.endswith('-signed') else name+'-signed'
            pkg = lookup(db, alt)
        key = pkg['name']+':'+pkg['arch'] if pkg else ref
        for old_row in records:
            if old_row['package'] == key:
                if origin not in old_row['evidence']:
                    old_row['evidence'].append(origin)
                return
        if not pkg:
            review.append(ref + ' 已移除、未配置完成或有多个架构，无法可靠关联 CVE。')
        rel = image_release(name)
        category = ('KERNEL' if rel or re.fullmatch(r'(proxmox|pve)-kernel-\d+\.\d+', name)
                    else 'MICROCODE' if name in MICRO else 'QEMU' if name == KVM
                    else 'SDN' if name in (NET, API) else 'SYSTEM')
        seq = history(pkg, events) if pkg else []
        lower = previous_version(seq)
        baseline = 'DPKG_LOG' if lower else 'UNKNOWN'
        if rel:
            lower = build if family(rel) == family(running) else None
            baseline = 'RUNNING_KERNEL' if lower else 'UNKNOWN'
        if lower and pkg and compare(lower, 'ge', pkg['source_version']):
            lower, baseline = None, 'UNKNOWN'
        scope = {'QEMU': 'VM_QEMU', 'SDN': 'MANAGEMENT_SERVICE'}.get(category, 'HOST')
        if scope != 'HOST' and origin == 'REGISTERED':
            review.append(name + ' 出现在系统登记中，请另核对请求来源。此包所查 CVE 本身无需重启宿主机。')
        if rel and family(rel) == family(running) and compare(rel, 'le', running) and (
                rel != running or not (newer and newer['release'] == rel)):
            scope = 'NO_NEWER_RELEASE'
            if origin == 'REGISTERED':
                review.append(name + ' 对应的内核已在运行或更旧，需核实实际重启原因。')
        if rel and family(rel) != family(running):
            notes.append(name + ' 属于不同内核系列，仅展示该版记录，不跨系列推断补丁。')
        evidence = (related_cves(pkg, lower, rel, running, notes)
                    if pkg and scope != 'NO_NEWER_RELEASE' else None)
        records.append(dict(package=key, category=category, scope=scope, evidence=[origin],
                            version=pkg['version'] if pkg else None,
                            kernel_release=rel, baseline=baseline,
                            log=[dict(time=local_time(at), old=old, new=new, file=f)
                                 for at, old, new, f in seq], cve_evidence=evidence))

    for ref in listed:
        add(ref, 'REGISTERED' if requested else 'ORPHAN_LIST')
    if newer:
        add(newer['package'], 'NEW_KERNEL')
    # Detect a matching CPU's package update even if a maintainer left no marker.
    # Installed microcode does not prove that this CPU received a changed blob.
    try:
        info = (PROC / 'cpuinfo').read_text()[:32768]
    except OSError:
        info = ''
    micro = ('intel-microcode' if 'GenuineIntel' in info else
             'amd64-microcode' if 'AuthenticAMD' in info else None)
    if micro:
        item = lookup(db, micro)
        seq = history(item, events) if item else []
        if seq and seq[-1][1] != seq[-1][2]:
            add(micro, 'MICROCODE_UPDATE')
            if not any(name.split(':')[0] == micro for name in listed):
                review.append(micro + ' 本次启动后有更新，需核实 CPU 是否适用，不能单凭包版本决定重启。')
    nearby = []
    if requested and not listed:
        for ref, seq in events.items():
            if abs(seq[-1][0] - ts) <= 180:
                nearby.append(dict(package=ref, time=local_time(seq[-1][0]), version=seq[-1][2]))
        if nearby:
            notes.append('标记前后 3 分钟内的包仅作时间线线索，未将它们认定为重启来源。')
    if before != [file_stamp(p) for p in artifacts]:
        review.append('检查期间重启标记、内核固定项或 dpkg 状态变化，请完成升级后重查。')
    if requested:
        status = 'REQUESTED'
    elif newer:
        status = 'KERNEL_PENDING'
    elif review:
        status = 'REVIEW'
    else:
        status = 'NO_SIGNAL'
    return dict(status=status, marker=requested, marker_mtime=local_time(ts), listed_packages=listed,
                boot_time=local_time(start), kernel_running=running, kernel_build=build,
                kernel_pending=newer['release'] if newer else None, installed_kernels=kernels,
                other_series=alternate, pins=pinned, packages=records, nearby_events=nearby,
                notes=list(dict.fromkeys(notes)), review=list(dict.fromkeys(review)))

def vm_cves(report):
    summary = report['summary']
    findings = {}
    for cve, (device, fixed) in QEMU_FIXES.items():
        gaps, hints = [], []
        for vm in report['vms']:
            ver = vm['running_version']
            if vm['state'] not in ('PARTIAL', 'BELOW') or not ver or not compare(ver, 'lt', fixed):
                continue
            gaps.append(vm['vmid'])
            if (cve == VHOST_CVE and vm['vhost'] in ('OPEN', 'CONFIGURED')
                    or cve == 'CVE-2026-144214' and 'e1000e' in vm['devices']
                    or cve == 'CVE-2026-132203' and 'xhci' in vm['devices']):
                hints.append(vm['vmid'])
        findings[cve] = dict(scope='VM_QEMU', target=fixed, device=device,
                             below_target_vmids=gaps, device_hint_vmids=hints)
    report['qemu_cves'] = findings
    report['vhost_timeline'] = TIMELINE
    summary['vhost_open_vmids'] = [v['vmid'] for v in report['vms'] if v['vhost']=='OPEN'
                                   and v['action'] != 'OK']
    summary['vhost_configured_only_vmids'] = [v['vmid'] for v in report['vms']
                                              if v['vhost']=='CONFIGURED' and v['action'] != 'OK']
    report['sdn']['cve'] = 'CVE-2026-158251'
    report['sdn']['scope'] = 'MANAGEMENT_SERVICE'

def finish(report, review=False, action=False):
    host = report['host']
    summary = report['summary']
    summary['host_reboot'] = host['status']
    summary['host_registered_packages'] = host['listed_packages'] if host['marker'] else []
    summary['host_kernel_pending'] = host['kernel_pending']
    summary['host_update_cves'] = sorted({c for rec in host['packages']
                                          if rec['scope'] == 'HOST' and rec['cve_evidence'] and
                                          ('REGISTERED' in rec['evidence'] or 'NEW_KERNEL' in rec['evidence'])
                                          for c in rec['cve_evidence']['cves']})
    summary['vm_switch_count'] = (len(summary.get('restart_vmids', [])) +
                                  len(summary.get('upgrade_first_vmids', []))) if 'vms' in report else None
    host_action = host['marker'] or bool(host['kernel_pending'])
    report['exit_code'] = 2 if review or host['review'] else int(action or host_action)
    return report


def audit(refresh, host_only=False):
    report = dict(node=socket.gethostname(), timestamp=datetime.datetime.now().astimezone().isoformat(
        timespec='seconds'), scope='local-node', issues=[], apt='cached', vms=[])
    issues = report['issues']
    if os.geteuid() != 0:
        raise ValueError('请在 PVE 宿主机上用 root 执行，以读取各 VM 的 /proc/PID/exe。')
    snap = packages()
    if not snap[MANAGER]['configured']:
        raise ValueError('pve-manager 未完整安装或 dpkg 不可用，请在 PVE 宿主机上运行。')
    report['pve_version'] = snap[MANAGER]['version']
    report['schema_version'] = 2
    supported = report['pve_version'].startswith('9.')
    if not supported and not host_only:
        issues.append('只对 PVE 9 官方包判定达标。其他分支需核实回移补丁或升级路径，勿跨版本混装。')
    if refresh:
        rc, _ = command(['apt-get', '-o', 'APT::Update::Error-Mode=any',
                         '-o', 'Acquire::Retries=1', '-o', 'Acquire::http::Timeout=20',
                         '-o', 'Acquire::https::Timeout=20', 'update'], timeout=240)
        report['apt'] = 'refreshed' if not rc else 'refresh_failed'
        if rc:
            issues.append('刷新 APT 索引失败，候选版本可能已过期。请检查 apt-get update 输出。')
    try:
        report['host'] = host_probe()
    except (OSError, ValueError, RuntimeError, OverflowError) as exc:
        # A host probe failure must never hide stale QEMU processes.
        report['host'] = dict(status='REVIEW', marker=(RUN/'reboot-required').exists(),
            marker_mtime=None, listed_packages=[], kernel_running=os.uname().release,
            boot_time=None, kernel_pending=None, installed_kernels=[], other_series=[],
            pins={}, packages=[], nearby_events=[], notes=[],
            review=['宿主机证据采集不完整，请检查 dpkg 及日志权限 (%s)。' % type(exc).__name__])
    report['host_reboot_marker'] = report['host']['marker']
    if host_only:
        report['scope'] = 'host-only'
        report.pop('vms')
        report['summary'] = {}
        return finish(report, bool(issues))
    packages_info = report['packages'] = describe_packages(snap, supported, report)
    for name, data in packages_info.items():
        if data['state'] in ('MISSING', 'INCOMPLETE', 'UNKNOWN') and supported:
            issues.append(name + ' 缺失、未配置完成或版本无法判断。')
    report['sdn'] = subnets(issues)
    report['sdn']['service_timing'] = service_hints()
    binaries = Binaries(packages_info[KVM])
    report['disk_verified'] = False
    main = None
    try:
        main = binaries.main_path()
        binaries.on_disk(main)
        report['disk_verified'] = True
    except ValueError as e:
        issues.append('QEMU 文件核验失败，' + str(e) + '。')
    except (OSError, RuntimeError):
        issues.append('无法读取当前 /usr/bin/kvm 或其实际文件。')
    inventory_issues = []
    live, stopped, conflicts = inventory(inventory_issues)
    issues.extend(inventory_issues)
    report['inventory_complete'] = not inventory_issues and not conflicts
    report['stopped_count'] = stopped
    for vmid, pid in sorted(live.items()):
        row = check_vm(vmid, pid, vmid in conflicts, binaries, supported)
        report['vms'].append(row)
    try:
        if snap != packages() or (main and not binaries.verify_snapshot(main)):
            report['disk_verified'] = False
            issues.append('检查期间软件包或可执行文件变化，请等升级完成后重查。')
    except (OSError, RuntimeError, ValueError):
        report['disk_verified'] = False
        issues.append('无法复核本次软件包快照，请重查。')
    if not report['disk_verified']:
        for row in report['vms']:
            row['action'] = 'REVIEW'
            row['note'] = row['note'] or '先核实宿主机 QEMU 可执行文件'
    summary = report['summary'] = {}
    for action in ('RESTART', 'UPGRADE_FIRST', 'REVIEW', 'OK'):
        summary[action.lower() + '_vmids'] = [r['vmid'] for r in report['vms']
                                               if r['action'] == action]
    summary['priority_vmids'] = [r['vmid'] for r in report['vms']
                                 if r['action'] != 'OK' and r['vhost'] in ('OPEN', 'CONFIGURED')]
    summary['upgrade_packages'] = [n for n, p in packages_info.items()
                                   if p['state'] in ('BELOW', 'PARTIAL')]
    summary['sdn_api_package'] = packages_info[API]['state']
    summary['qemu_package'] = packages_info[KVM]['state']
    summary['qemu_runtime'] = (
        'REVIEW' if summary['review_vmids'] or not report['disk_verified']
        or not report['inventory_complete']
        else 'UPGRADE_FIRST' if summary['upgrade_first_vmids']
        else 'RESTART' if summary['restart_vmids']
        else 'OK' if live else 'NO_RUNNING_VM')
    review = bool(issues or summary['review_vmids'])
    action = bool(summary['upgrade_packages'] or summary['restart_vmids']
                  or summary['upgrade_first_vmids'])
    vm_cves(report)
    return finish(report, review, action)

PKG_TEXT = {'FIXED': '达标', 'PARTIAL': '补丁不完整', 'BELOW': '低于目标',
            'INCOMPLETE': '安装未完成', 'MISSING': '未安装', 'UNKNOWN': '待核实'}
ACTIONS = {'OK': '运行版达标', 'RESTART': '已装补丁，待切换',
           'UPGRADE_FIRST': '先升级，再切换', 'REVIEW': '待复核'}
VHOST_TEXT = {'OPEN': '已打开', 'CONFIGURED': '参数启用', 'NOT_SEEN': '未见', 'UNKNOWN': '未知'}
IMAGE_TEXT = {'CURRENT': '同文件', 'IDENTICAL_COPY': '内容一致',
              'DIFFERENT': '不同文件', 'UNKNOWN': '未知'}
TIMING = {'PREDATES': '主进程早于模块更新', 'NOT_EARLIER': '未见明显早于更新', 'UNKNOWN': '时间未知'}

def id_lines(title, ids):
    if ids:
        print('  %s (%d)' % (title, len(ids)))
        for i in range(0, len(ids), 14):
            print('    ' + ' '.join(map(str, ids[i:i+14])))

HOST_TEXT = {'REQUESTED': '系统已请求重启', 'KERNEL_PENDING': '有内核更新待引导',
             'REVIEW': '需要人工核实', 'NO_SIGNAL': '未见明确重启信号'}
PROOF = {'REGISTERED': '系统登记', 'NEW_KERNEL': '待引导内核',
         'MICROCODE_UPDATE': '本次开机后更新', 'ORPHAN_LIST': '孤立清单'}
KIND = {'KERNEL': '宿主机内核', 'MICROCODE': 'CPU 微码', 'QEMU': 'QEMU 用户态',
        'SDN': 'SDN 管理服务', 'SYSTEM': '系统包'}

def print_host(host, details):
    print('\n宿主机  |  ' + HOST_TEXT[host['status']])
    print('  运行内核  %s    启动时间  %s' % (host['kernel_running'], host['boot_time'] or '未知'))
    if host['kernel_pending']:
        print('  同系列待引导版本  %s  ·  需引导该版本或同系列更高补丁版本后复查 uname -r。'
              % host['kernel_pending'])
    if host['pins']:
        print('  固定内核  下次启动 %s  ·  长期 %s' %
              (host['pins'].get('next', '无'), host['pins'].get('persistent', '无')))
    if host['other_series']:
        print('  其他较新系列  ' + ', '.join(host['other_series']))
    if details:
        for k in host['installed_kernels']:
            print('  镜像  %s  %s  %s' % (k['package'], k['version'],
                                        '可见' if k['image_present'] else '/boot 未见'))
    if host['marker']:
        print('  /run/reboot-required  最后修改 ' + str(host['marker_mtime']))
    else:
        print('  未见 /run/reboot-required。缺少标记不能排除需要重启。')
    if host['listed_packages']:
        print('  /run/reboot-required.pkgs  ' + '  '.join(host['listed_packages']))
    for item in host['packages']:
        print('\n  [%s] %s  %s  %s' % ('、'.join(PROOF[t] for t in item['evidence']),
              item['package'], item['version'] or '当前版本未知', KIND[item['category']]))
        if item['log']:
            for line in (item['log'] if details else item['log'][-1:]):
                print('    %s  %s → %s  (%s)' % (line['time'], line['old'] or '新装',
                                                   line['new'], line['file']))
        ev = item['cve_evidence']
        if item['scope'] == 'NO_NEWER_RELEASE':
            print('    未见高于运行版的更新，跳过此包的旧 CVE。')
            continue
        if item['scope'] in ('VM_QEMU', 'MANAGEMENT_SERVICE'):
            print('    此包的 CVE 单独列出，不归入宿主机重启 CVE。')
        if not ev:
            print('    CVE  版本依据不足，无法关联。')
            continue
        for advisory in ev['advisories']:
            print('    公告  %(psa)s  %(cve)s  修复内核 %(fixed)s' % advisory)
        if ev['changelog']:
            window = (('(%s, %s]' % (ev['from_exclusive'], ev['to_inclusive']))
                      if ev['from_exclusive'] else '仅当前版本 ' + ev['to_inclusive'])
            print('    更新日志  %s  ·  已读 %d 个版本' % (window, ev['releases_checked']))
            if ev['lower_seen'] is False:
                print('    本地日志未覆盖到起始版本，关联清单可能不完整。')
            if details:
                print('    ' + ev['changelog'])
                for entry in ev['mentions']:
                    print('    %s  %s' % (entry['version'], '  '.join(entry['cves'])))
            elif ev['mentions']:
                ids = sorted({v for entry in ev['mentions'] for v in entry['cves']})
                print('    日志提及  ' + '  '.join(ids[:6]) +
                      ('  … 共 %d 个，用 --cves 展开' % len(ids) if len(ids) > 6 else ''))
            else:
                print('    匹配的日志条目未列出 CVE。')
        else:
            print('    本地未找到与源包版本匹配的更新日志。')
        if not ev['cves']:
            print('    未确认关联 CVE，不代表没有安全修复。')
    if host['nearby_events']:
        print('  同时段包变动（仅线索）  ' + '  '.join(
            e['package'] for e in host['nearby_events'][:12]))
    if host['packages']:
        print('  系统标记说明重启请求来自哪些包。日志中的 CVE 仅表示版本记录提及，不证明本机可被利用。')
    for note in host['notes']:
        print('  提示  ' + note)
    for issue in host['review']:
        print('  待复核  ' + issue)

def show_plan(report):
    s, host = report['summary'], report['host']
    print('\n维护建议  |  分开判断宿主机、VM 和管理服务')
    if host['marker'] or host['kernel_pending']:
        print('  宿主机  ' + HOST_TEXT[host['status']] + '。核实启动项，安排迁出或维护窗口。')
    else:
        print('  宿主机  ' + HOST_TEXT[host['status']] + '。')
    print('  VM       ' + {'OK': '运行版均已达标。', 'NO_RUNNING_VM': '无活动 VM。',
        'REVIEW': '有进程待核实，请保留已知待处理项并复查。',
        'UPGRADE_FIRST': '先升级本机 QEMU 再完整关机开机，或在线迁至已修复的节点。',
        'RESTART': '本机 QEMU 已更新，完整关机开机或热迁移可替换旧进程。'}[s['qemu_runtime']])
    print('  SDN      ' + ('包版本达标，核实服务是否已加载更新。' if s['sdn_api_package']=='FIXED'
                       else '核实并更新 API 包，确认管理服务重新加载。') + '此项通常无需重启 VM 或整机。')
    if s['vm_switch_count'] and (host['marker'] or host['kernel_pending']):
        print('  如合并维护，先确保 QEMU 达标，核对 HA 和 onboot。已随宿主机重新启动且复查达标的 VM 无需重复停机。')

def print_vm_cves(report):
    print('\nQEMU  |  新版 QEMU 进程启动后补丁生效。以下三项通常无需重启整机。')
    unknown = sum(r['state'] == 'UNKNOWN' for r in report['vms'])
    if unknown:
        print('  另有 %d 台版本无法判断，未计入以下各 CVE 的版本统计。' % unknown)
    for cve, item in report['qemu_cves'].items():
        print('  %-17s %-14s >=%-12s 运行版未达标 %d 台  ·  有相关设备线索 %d 台'
              % (cve, item['device'], item['target'], len(item['below_target_vmids']),
                 len(item['device_hint_vmids'])))
    print('  设备按 /proc 文件描述符与启动参数识别。PCI 仅统计 e1000e 线索，未见设备不能排除风险。')
    s = report['summary']
    print('  待处理或待复核中  /dev/vhost-net 已打开 %d 台  ·  仅见启用参数 %d 台'
          % (len(s['vhost_open_vmids']), len(s['vhost_configured_only_vmids'])))
    print('  CVE-2026-137688 于 2026-12-22 公开，北京时间 17:29:46 发布 CVE 记录。Proxmox 公告为 12 月 23 日。')

def display(report, show_all, details=False, compact=False):
    summary = report['summary']
    verdict = ['所查范围内未发现待处理项', '需要处理', '检查未完成或有项目待复核']
    print('PVE 安全巡检  |  %s  |  PVE %s  |  %s' %
          (report['node'], report['pve_version'], report['timestamp']))
    print('安全检查  '+verdict[report['exit_code']])
    print_host(report['host'], details)
    if report['scope'] == 'host-only':
        for issue in report['issues']:
            print('  待复核  ' + issue)
        return
    vms = report['vms']
    show_plan(report)
    runtime_text = {'OK': '所查 CVE 版本基线达标', 'NO_RUNNING_VM': '无活动 VM',
                    'REVIEW': '存在未确认项，请看下方明细',
                    'RESTART': '%d 台仍在用旧版，需切换进程' % len(summary['restart_vmids']),
                    'UPGRADE_FIRST': '%d 台需先升级再切换' % len(summary['upgrade_first_vmids'])}
    print('\nSDN API 包 %s  |  QEMU 包 %s  |  运行状态 %s' % (
          PKG_TEXT[summary['sdn_api_package']], PKG_TEXT[summary['qemu_package']],
          runtime_text[summary['qemu_runtime']]))
    print('\n软件包  |  SDN CVE-2026-158251  /  QEMU CVE-2026-137688')
    print('  包名                     已安装          APT 候选        检查目标        结果')
    for name, p in report['packages'].items():
        suffix = []
        if p['state'] in ('PARTIAL', 'BELOW'):
            suffix.append('候选达标' if p['candidate_state'] == 'FIXED' else '未见达标候选')
        elif p['newer_candidate']:
            suffix.append('另有新版')
        if not p['repo_seen']:
            suffix.append('索引未见源版本')
        if p['held']:
            suffix.append('已锁定')
        if name == NET:
            suffix.append('配套包')
        if p['state'] == 'INCOMPLETE':
            suffix.append(p['dpkg'])
        if name == KVM and not report['disk_verified']:
            suffix.append('磁盘文件未核实')
        note = '，'.join([PKG_TEXT[p['state']]] + suffix)
        print('  %-24s %-15s %-15s %-15s %s' %
              (name, p['version'] or '-', p['candidate'] or '-', '>='+p['target'], note))
    print('  APT  ' + {'cached': '使用本机缓存。加 --refresh 可先刷新索引。',
                      'refreshed': '本次已刷新索引。', 'refresh_failed': '刷新失败，候选仅供参考。'}[report['apt']])
    if summary['upgrade_packages']:
        print('  待升级  ' + ' '.join(summary['upgrade_packages']))
    if any(p['state'] == 'PARTIAL' for p in report['packages'].values()) or any(
            row['state'] == 'PARTIAL' for row in vms):
        print('  11.1.3-5/-6 为初步修复，按 11.1.3-7 的补充修复验收。')
    print_vm_cves(report)
    print('\n本机 QEMU  |  活动或待核实 %d  ·  运行版达标 %d  ·  已停止 %d' %
          (len(vms), len(summary['ok_vmids']), report['stopped_count']))
    if compact:
        print('  已装待切换 %d 台  ·  先升级再切换 %d 台  ·  待核实 %d 台' %
              (len(summary['restart_vmids']), len(summary['upgrade_first_vmids']),
               len(summary['review_vmids'])))
    else:
        id_lines('补丁已装，需切换 QEMU 进程的 VMID', summary['restart_vmids'])
        id_lines('先升级 QEMU，之后需切换进程的 VMID', summary['upgrade_first_vmids'])
        id_lines('状态待复核的 VMID', summary['review_vmids'])
        if summary['vhost_open_vmids'] and summary['vhost_configured_only_vmids']:
            id_lines('优先核实，已打开 /dev/vhost-net 的 VMID', summary['vhost_open_vmids'])
            id_lines('仅见启用参数的 VMID', summary['vhost_configured_only_vmids'])
        elif summary['priority_vmids'] and len(summary['priority_vmids']) == len(vms) - len(summary['ok_vmids']):
            print('  上述 %d 台待处理或待复核 VM 均发现 vhost-net 设备或启用参数。' % len(summary['priority_vmids']))
        else:
            id_lines('以上 VM 中优先检查 vhost-net 的 VMID', summary['priority_vmids'])
    if summary['qemu_runtime'] == 'NO_RUNNING_VM':
        print('  本次未发现活动进程。已关机 VM 下次正常启动时会使用磁盘版本。')
    elif summary['qemu_runtime'] == 'OK':
        print('  本次所查 VM 均已运行达标版本，无需为该漏洞再次关机开机。')
    if show_all and vms:
        print('\n  VMID      PID       QEMU 运行版      文件比对      vhost-net   处理')
        for r in vms:
            image, net = IMAGE_TEXT[r['image']], VHOST_TEXT[r['vhost']]
            print('  %-9d %-9d %-16s %s  |  %s  |  %s%s' % (
                r['vmid'], r['pid'], r['running_version'] or '?', image+' '*(8-2*len(image)),
                net+' '*(8-2*len(net)), ACTIONS[r['action']], '  '+r['note'] if r['note'] else ''))
    elif vms:
        sets = collections.Counter((r['running_version'] or '?', r['action'], r['note']) for r in vms)
        for (version, action, note), count in sets.items():
            print('  %-16s × %-5d %s  %s' % (version, count, ACTIONS[action], note))
    if summary['restart_vmids'] or summary['upgrade_first_vmids']:
        print('  在达标节点从 PVE 正常关机，确认停止后再启动，或在线迁至已达标节点。')
        print('  客户机内 reboot 无法替换宿主机 QEMU。操作后请在当前承载节点复查。')
        print('  列表按 QEMU 运行版本生成。vhost-net 用于排优先级，不能据此断言每台都可被利用。')
    if any(r['action'] == 'REVIEW' and r['image'] == 'DIFFERENT' for r in vms):
        print('  对版本不明且与磁盘不同的进程，请检查启动日志。无法确认时，建议在达标节点切换后复查。')
    sdn = report['sdn']
    detail = {'UNKNOWN': '不可确认', 'ABSENT': '未发现配置文件',
              'READ': '已读 %d 个子网标题' % sdn['headers'], 'REVIEW': '标题格式待复核'}
    print('\nSDN  |  subnets.cfg  ' + detail[sdn['status']])
    id_lines('需人工检查的行号', sdn['review_lines'])
    print('  ' + '  ·  '.join(n + ' ' + TIMING[t] for n, t in sdn['service_timing'].items()))
    print('  时间仅供参考，不能确认 Perl 模块已重载。若进程较早，请核实服务重载记录。')
    print('  仅检查包版本和子网标题格式，不审计授权或历史入侵。')
    if report['issues']:
        print('\n待复核')
        for issue in dict.fromkeys(report['issues']):
            print('  - ' + issue)

# Node update workflow. All modes other than explicit --update use only
# diagnostic commands, except for the documented cache refresh and --save-frr.
import fcntl
import shutil
import tempfile
import tarfile
import time

ROOT = Path('/var/lib/pve-node-update')
FROOT = Path('/etc/frr')
DEFAULT_PROXY = Path('/etc/default/pveproxy')
HOSTS = Path('/etc/hosts')
DEBIAN_VER = Path('/etc/debian_version')
DEV = Path('/dev')
CACHE_OFF = ['-o','Dir::Cache::pkgcache=', '-o','Dir::Cache::srcpkgcache=']
FRR_ENV = {'VTYSH_PAGER':'cat', 'PAGER':'cat', 'VTYSH_HISTFILE':'/dev/null'}
ENV.update(FRR_ENV)
APTENV = dict(ENV, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l',
              APT_LISTCHANGES_FRONTEND='none')
APT_APPLY = ['apt-get','-y','--no-remove','-o','DPkg::Lock::Timeout=90',
             '-o','Dpkg::Options::=--force-confold','-o','APT::Get::AllowUnauthenticated=false',
             '-o','APT::Get::allow-downgrades=false','-o','APT::Get::allow-change-held-packages=false']
APP = 'pve-node-update.sh'

class Blocked(Exception):
    pass

def must(ok, reason):
    if not ok:
        raise Blocked(reason)

def say(text):
    print(text, file=sys.stderr, flush=True)

def clean_ip(value):
    try:
        addr = ipaddress.ip_address(str(value).split('%')[0].split('/')[0])
        addr = getattr(addr,'ipv4_mapped',None) or addr
        if (addr.is_unspecified or addr.is_link_local or addr.is_loopback or
                addr.is_multicast or str(addr)=='255.255.255.255'):
            return None
        return str(addr)
    except ValueError:
        return None

def run_json(argv):
    rc, body = command(argv,10)
    try:
        return json.loads(body) if not rc else None
    except ValueError:
        return None

def management(manual=None,pve=True):
    addresses = {}
    for link in run_json(['ip','-j','address','show']) or []:
        iface = link.get('ifname','?')
        if link.get('operstate')=='DOWN':
            continue
        for a in link.get('addr_info',[]):
            ip = clean_ip(a.get('local'))
            if ip and a.get('scope')=='global' and not any(
                a.get(k) for k in ('tentative','dadfailed','deprecated')):
                addresses.setdefault(ip,[]).append(iface)
    node = socket.gethostname().split('.')[0]
    choices = []
    def add(value, source):
        ip = clean_ip(value)
        if ip and ip in addresses and not any(x['ip']==ip for x in choices):
            choices.append(dict(ip=ip, interface=','.join(addresses[ip]), source=source))
    if manual:
        add(manual,'指定地址')
        must(choices,'--mgmt-ip 必须是本机当前有效的全局作用域地址。')
    # Prefer the actual pveproxy listener over hostname or routing heuristics.
    _, listeners = command(['ss','-H','-lnt','sport = :8006'],5) if pve else (1,'')
    explicit = set()
    wildcard = False
    for line in listeners.splitlines():
        fields = line.split()
        if len(fields)<4 or not fields[3].endswith(':8006'):
            continue
        host = fields[3].rsplit(':',1)[0].strip('[]')
        if host in ('*','::','0.0.0.0'):
            wildcard = True
        ip = clean_ip(host)
        if ip:
            explicit.add(ip)
            add(ip,'8006 监听')
    try:
        for line in DEFAULT_PROXY.read_text().splitlines() if pve else []:
            m = re.fullmatch(r"""\s*LISTEN_IP\s*=\s*['"]?([\w:.%]+)['"]?\s*(?:#.*)?""",line)
            if m:
                add(m[1],'pveproxy 配置')
    except OSError:
        pass
    ssh = os.environ.get('SSH_CONNECTION','').split()
    if len(ssh)==4:
        add(ssh[2],'SSH 本机端')
    try:
        for line in HOSTS.read_text().splitlines():
            cols=line.split('#',1)[0].split()
            if len(cols)>1 and any(v.split('.')[0].lower()==node.lower() for v in cols[1:]):
                add(cols[0],'节点 hosts')
    except OSError:
        pass
    try:
        members=json.loads((PVE/'.members').read_text()) if pve else {}
        add(members.get('nodelist',{}).get(node,{}).get('ip'),'PVE 节点地址')
    except (OSError,ValueError,AttributeError):
        pass
    for key in ('ahostsv4','ahostsv6'):
        rc, names = command(['getent',key,node],4)
        for line in names.splitlines() if not rc else []:
            if line.split():
                add(line.split()[0],'节点名解析')
    for flag in ('-4','-6'):
        routes=run_json(['ip','-j',flag,'route','show','default']) or []
        for route in sorted(routes,key=lambda x: x.get('metric',0)):
            add(route.get('prefsrc'),'默认路由源地址')
            for ip, links in addresses.items():
                if route.get('dev') in links and ipaddress.ip_address(ip).version==int(flag[-1]):
                    add(ip,'默认路由接口推测')
    if not choices and len(addresses)==1:
        add(next(iter(addresses)),'唯一可见地址推测')
    ip = choices[0]['ip'] if choices else None
    url = None
    if pve and ip and (not explicit or wildcard or ip in explicit):
        url = 'https://' + ('['+ip+']' if ':' in ip else ip) + ':8006/'
    return dict(selected=choices[0] if choices else None, candidates=choices,
                other_local_addresses=addresses if not choices else {}, url=url,
                listener_seen=bool(explicit or wildcard))

# Local hardware inventory. We never connect to a BMC over the network. IPMI
# data is parsed through field allowlists. Never collect user lists, credentials,
# raw FRU blobs or SEL dumps. Do not call a shell with any inventory value.
SYS = Path('/sys')
OS_RELEASE = Path('/etc/os-release')
DMI_KEYS = ('sys_vendor','product_name','product_version','product_serial','product_sku',
            'board_vendor','board_name','board_version','board_serial','chassis_serial',
            'chassis_asset_tag','bios_vendor','bios_version','bios_date')

def printable(value, limit=150):
    if value is None:
        return None
    val=' '.join(''.join(c for c in str(value) if c.isprintable()).split())[:limit]
    return val or None

def meaningful(value):
    val=printable(value)
    if not val or val.casefold().strip('. ') in (
            'none','unknown','default string','to be filled by o.e.m','to be filled by oem',
            'not specified','not available','n/a','system serial number','not set','no asset tag'):
        return None
    return val

def read_local(path,limit=4096):
    try:
        with path.open('r',encoding='utf-8',errors='replace') as f:
            return f.read(limit).strip()
    except OSError:
        return ''

def text_fields(body):
    result={}
    for row in body.splitlines():
        key,sep,value=row.partition(':')
        if sep and value.strip():
            result[key.strip().casefold()]=printable(value)
    return result

def select_fields(body,keys):
    fields=text_fields(body)
    return {k:meaningful(fields.get(k.casefold())) for k in keys if meaningful(fields.get(k.casefold()))}

def integer(x):
    try:
        return int(x)
    except (TypeError,ValueError,OverflowError):
        return None

def binary_size(value):
    if value is None:
        return '未知'
    for size,unit in [(2**40,'TiB'),(2**30,'GiB'),(2**20,'MiB'),(2**10,'KiB'),(1,'B')]:
        if value>=size or size==1:
            return ('%.2f'%(value/size)).rstrip('0').rstrip('.')+' '+unit

def show(value):
    return '未读到' if value is None or value=='' else str(value)

def state_label(value):
    if value is None:
        return '未读到'
    return {'true':'是','false':'否','on':'开启','off':'关闭','previous':'恢复上次状态',
            'always-off':'保持关闭','always-on':'自动开机','static address':'静态地址',
            'dhcp address':'DHCP','disabled':'未启用'}.get(value.casefold(),value)

def join_fields(*values):
    return '  ·  '.join(str(v) for v in values if v is not None and v!='') or '未读到'

def sane_mac(value):
    return value.lower() if value and re.fullmatch(r'(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}',value) else None

def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value)) if value else None
    except ValueError:
        return None

def ipmi_lan(text,ch):
    raw=text_fields(text)
    addr=ipv4(raw.get('ip address'))
    mac=sane_mac(raw.get('mac address'))
    if not (addr or mac):
        return None
    return dict(channel=ch,ip=clean_ip(addr),source=raw.get('ip address source'),
                netmask=ipv4(raw.get('subnet mask')),gateway=ipv4(raw.get('default gateway ip')),
                mac=mac,vlan=raw.get('802.1q vlan id'),medium='LAN')

def ipmi(channel=None,deep=False):
    """Select a LAN locally. In full reports discover all responding 802.3 channels."""
    available=bool(shutil.which('ipmitool',path=ENV['PATH']))
    device=next((str(DEV/n) for n in ('ipmi0','ipmi/0','ipmidev/0') if (DEV/n).exists()),None)
    out=dict(addresses=[],note=None,available=available,device=device,lan=[],discovery_partial=False,
             controller={},chassis={},fru={},sensors=[],alerts=[],unavailable=[],sel={},events=[],
             watts=None,deep=deep)
    def add_addr(ip,method):
        if ip and not any(i['ip']==ip for i in out['addresses']):
            out['addresses'].append(dict(ip=ip,source=method))
    def read_lan(ch):
        rc,body=command(['ipmitool','-I','open','lan','print']+([] if ch is None else [str(ch)]),5)
        if rc==0:
            item=ipmi_lan(body,ch)
            if item is not None:
                if item['ip'] or item['mac'] or channel is not None:
                    out['lan'].append(item)
                add_addr(item['ip'],'本地 IPMI '+('默认通道' if ch is None else '通道 '+str(ch)))
        return rc
    if available:
        start=time.monotonic()
        if channel is not None:
            read_lan(channel)
        elif deep:
            # Check the channel medium before asking for LAN parameters. Some
            # older BMCs lack channel info, so also try the ordinary LAN default.
            found_medium=False
            for ch in [1,8,2,3,0,4,5,6,7,9,10,11]:
                if time.monotonic()-start>14:
                    out['discovery_partial']=True
                    break
                rc,body=command(['ipmitool','-I','open','channel','info',str(ch)],3)
                if rc==125:
                    out['discovery_partial']=True
                    break
                if rc==0 and re.search(r'(?i)802\.3\s+LAN',body):
                    found_medium=True
                    if read_lan(ch)!=0:
                        out['discovery_partial']=True
                        continue
            if not out['addresses']:
                default_rc=read_lan(None)
                if out['lan'] and out['lan'][-1]['channel'] is None:
                    last=out['lan'][-1]
                    if any(x['ip']==last['ip'] and x['mac']==last['mac'] for x in out['lan'][:-1]):
                        out['lan'].pop()
                if not found_medium and not out['addresses'] and device and default_rc!=125:
                    for ch in [1,8,2,3,0,4,5,6,7,9,10,11]:
                        if time.monotonic()-start>15:
                            out['discovery_partial']=True
                            break
                        if read_lan(ch)==125 or out['addresses']:
                            break
        else:
            for ch in [1,8,None,2,3,0,4,5,6,7,9,10,11]:
                rc=read_lan(ch)
                if out['addresses'] or rc==125 or time.monotonic()-start>12:
                    break
    if not out['addresses'] and channel is None and shutil.which('racadm',path=ENV['PATH']):
        rc,body=command(['racadm','get','iDRAC.IPv4'],8)
        if not rc:
            for val in re.findall(r'(?mi)^\s*(?:IP Address|IPv4 Address|Address)\s*[:=]\s*([\d.]+)\s*$',body):
                add_addr(clean_ip(ipv4(val)),'本机 iDRAC / racadm')
    if not out['addresses']:
        if not available:
            out['note']='缺少 ipmitool，PVE 的 --update 默认会补装。'
        elif not device:
            out['note']='未发现本地 IPMI 设备，请核实 BMC 和 OpenIPMI 驱动。'
        else:
            out['note']='未读到有效 BMC IPv4，请核实通道、权限或 BMC LAN 配置。'
    if deep:
        if available:
            ipmi_details(out)
        else:
            out['unavailable'].append('ipmitool 未安装')
    return out

def parse_sdr(body):
    rows=[]
    for line in body.splitlines():
        # sdr elist: name | number | state | entity | reading / discrete state
        parts=[printable(x) or '' for x in line.split('|',4)]
        if len(parts)!=5 or not parts[0]:
            continue
        name,num,state,entity,reading=parts
        state=state.lower()
        low=(name+' '+reading).lower()
        family=('temperature' if re.search(r'\b(degrees? [cf]|temp\w*|inlet|exhaust)\b',low) else
                'fan' if re.search(r'\brpm\b|\bfan',low) else
                'power' if re.search(r'\b(psu|ps\d|power|watts?|pwr)',low) else 'other')
        fault=state in ('nc','cr','nr','lnc','lcr','lnr','unc','ucr','unr','critical','non-critical','non-recoverable')
        # Discrete readings may be 'ok' even when a failure bit is asserted.
        negative=re.search(r'(?i)\b(no (?:faults?|failure)|deasserted|not asserted|not detected)\b',reading)
        if state not in ('ns','na','n/a','disabled') and not negative and re.search(
                r'(?i)\b(failure detected|power supply failure|ac lost|input lost|predictive failure|'
                r'redundancy lost|uncorrectable ecc|drive fault|fan failure|power supply input lost)\b',reading):
            fault=True
        rows.append(dict(name=name,number=num,state=state,entity=entity,reading=reading,
                         group=family,alert=bool(fault)))
    return rows

def ipmi_details(bmc):
    # Keep probes sequential. Individual BMCs can have very different SDR sizes.
    misses=0
    started=time.monotonic()
    def query(words,timeout=6):
        nonlocal misses
        if misses>=2 or time.monotonic()-started>60:
            bmc['unavailable'].append(words+' 未继续读取')
            return ''
        rc,body=command(['ipmitool','-I','open',*words.split()],timeout)
        if rc or not body.strip():
            if rc==125:
                misses+=1
            bmc['unavailable'].append(words+(' 超时或不可用' if rc==125 else ' 未返回可用数据'))
            return ''
        return body
    bmc['controller']=select_fields(query('mc info'),['Device ID','Device Revision','Firmware Revision',
            'IPMI Version','Manufacturer ID','Manufacturer Name','Product ID','Product Name','Device Available'])
    if not bmc['controller'] and not bmc['lan'] and not bmc['device']:
        bmc['unavailable'].append('无本地控制器响应，跳过传感器与事件')
        return
    if not bmc['controller'] and not bmc['unavailable']:
        bmc['unavailable'].append('未识别控制器信息')
    bmc['chassis']=select_fields(query('chassis status'),['System Power','Power Overload','Power Interlock',
            'Main Power Fault','Power Control Fault','Power Restore Policy','Last Power Event',
            'Chassis Intrusion','Front-Panel Lockout','Drive Fault','Cooling/Fan Fault'])
    bmc['fru']=select_fields(query('fru print 0',9),['Chassis Type','Chassis Part Number','Chassis Serial',
            'Board Mfg','Board Product','Board Serial','Board Part Number','Product Manufacturer',
            'Product Name','Product Part Number','Product Serial','Product Asset Tag'])
    for key in ['Power Overload','Main Power Fault','Power Control Fault','Drive Fault','Cooling/Fan Fault']:
        if bmc['chassis'].get(key,'').lower() in ('true','yes','active','asserted','on','1'):
            bmc['alerts'].append('机箱报告 '+key)
    reading=query('dcmi power reading')
    m=re.search(r'(?im)^\s*Instantaneous power reading\s*:\s*(\d+)\s*Watts?\b',reading)
    if m and not re.search(r'(?im)reading state(?: is)?\s*:\s*(?:not active|inactive|deactivated|disabled)',reading):
        bmc['watts']=int(m[1])
    bmc['sel']=select_fields(query('sel info'),['Entries','Percent Used','Last Add Time','Last Del Time','Overflow'])
    if bmc['sel'].get('Overflow','').lower() in ('true','yes','1'):
        bmc['alerts'].append('SEL 报告日志溢出')
    if bmc['sel'].get('Entries')!='0':
        for row in query('sel list last 5',8).splitlines()[-5:]:
            parts=[printable(col,100) or '' for col in row.split('|')]
            if len(parts)>=4 and re.fullmatch(r'[0-9a-fA-F]+',parts[0]):
                bmc['events'].append('  '.join(parts[:6]))
    raw=query('sdr elist',35)
    bmc['sensors']=parse_sdr(raw)
    if raw and not bmc['sensors']:
        bmc['unavailable'].append('无法识别 SDR 返回格式')
    for row in bmc['sensors']:
        if row['alert']:
            bmc['alerts'].append(join_fields(row['name'],row['state'],row['reading']))

def cpu_summary():
    data=run_json(['lscpu','-J'])
    fields={}
    def collect(items):
        for item in items if isinstance(items,list) else []:
            if isinstance(item,dict):
                k=str(item.get('field','')).strip().rstrip(':')
                fields[k]=printable(item.get('data'))
                collect(item.get('children'))
    if isinstance(data,dict):
        collect(data.get('lscpu'))
    models=set()
    sockets=set()
    cores=set()
    count=0
    for block in read_local(PROC/'cpuinfo',8*1024**2).split('\n\n'):
        row=text_fields(block)
        if 'processor' not in row:
            continue
        count+=1
        if row.get('model name'):
            models.add(row['model name'])
        if row.get('physical id') is not None:
            sockets.add(row['physical id'])
            if row.get('core id') is not None:
                cores.add((row['physical id'],row['core id']))
    ns=integer(fields.get('Socket(s)')) or len(sockets) or None
    nc=integer(fields.get('Core(s) per socket'))
    return dict(model=' / '.join(sorted(models)) or fields.get('Model name'),architecture=fields.get('Architecture') or os.uname().machine,
                sockets=ns,cores=len(cores) or (nc*ns if ns and nc else None),
                threads=count or integer(fields.get('CPU(s)')),numa=integer(fields.get('NUMA node(s)')),
                virtualization=fields.get('Virtualization'))

def memory_summary(detail):
    fields=text_fields(read_local(PROC/'meminfo',16384))
    def mib(label):
        n=integer((fields.get(label) or '-').split()[0])
        return 1024*n if n is not None else None
    data=dict(total=mib('memtotal'),available=mib('memavailable'),swap=mib('swaptotal'),
              swap_free=mib('swapfree'),dimms=[],slots=None,ecc=[],dimm_bytes=None)
    if not detail:
        return data
    rc,body=command(['dmidecode','--type','16,17'],10)
    if rc:
        return data
    slots=0
    total=0
    count=0
    unparsed=False
    for part in re.split(r'(?m)^Handle\s+0x',body):
        info=text_fields(part)
        if re.search(r'(?m)^Physical Memory Array\s*$',part):
            correction=info.get('error correction type')
            if correction and correction not in data['ecc']:
                data['ecc'].append(correction)
            continue
        if not re.search(r'(?m)^Memory Device\s*$',part):
            continue
        slots+=1
        size=info.get('size','')
        if 'no module installed' in size.lower() or size in ('0 MB','0 GB'):
            continue
        match=re.fullmatch(r'(\d+)\s+([KMGT])B',size,re.I)
        if match:
            total+=int(match[1])*(1024**('KMGT'.index(match[2].upper())+1))
            count+=1
        else:
            unparsed=True
        data['dimms'].append(dict(slot=info.get('locator') or info.get('bank locator'),size=size,
            type=info.get('type'),rate=meaningful(info.get('configured memory speed')) or
            meaningful(info.get('configured clock speed')) or info.get('speed'),
            vendor=meaningful(info.get('manufacturer')),model=meaningful(info.get('part number')),
            serial=meaningful(info.get('serial number'))))
    data['slots']=slots or None
    data['dimm_bytes']=total if count and not unparsed else None
    return data

def pci_inventory():
    rc,text=command(['lspci','-D'],8)
    pci={}
    for row in text.splitlines() if rc==0 else []:
        addr,_,desc=row.partition(' ')
        if re.fullmatch(r'[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]',addr):
            pci[addr]=printable(desc)
    return pci

def storage_summary(detail,pci):
    devices=run_json(['lsblk','-J','-b','-d','-o','NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,ROTA'])
    disks=[]
    for row in (devices or {}).get('blockdevices',[]) if isinstance(devices,dict) else []:
        name=printable(row.get('name'))
        if not name or row.get('type')!='disk' or re.match(r'^(?:zd|nbd|zram|ram|loop|rbd|drbd)\d+',name):
            continue
        transport=printable(row.get('tran'))
        kind=('NVMe' if name.startswith('nvme') or transport=='nvme' else
              '旋转盘' if row.get('rota') in (1,'1',True) else
              '非旋转盘' if row.get('rota') in (0,'0',False) else '磁盘')
        disks.append(dict(name=name,kind=kind,bytes=integer(row.get('size')),transport=transport,
                          model=meaningful(row.get('model')),serial=meaningful(row.get('serial'))))
    pools=[]
    arrays=[]
    notes=[]
    alerts=[]
    if not disks:
        notes.append('未识别到系统可见磁盘，检查 lsblk 或存储控制器。')
    controllers=[desc for desc in pci.values() if desc and re.search(
        r'(?i)RAID bus controller|Serial Attached SCSI controller|SCSI storage controller|SATA controller',desc)]
    if any('raid' in name.lower() for name in controllers):
        notes.append('检测到 RAID 控制器，系统可见的逻辑盘无法代表全部成员盘健康。')
    if detail and shutil.which('zpool',path=ENV['PATH']):
        rc,body=command(['zpool','list','-Hp','-o','name,size,alloc,free,health'],12)
        if rc:
            notes.append('未读到 ZFS 池状态。')
        for line in body.splitlines() if rc==0 else []:
            cols=line.split()
            if len(cols)==5 and integer(cols[1]) is not None:
                pools.append(dict(name=printable(cols[0]),size=integer(cols[1]),allocated=integer(cols[2]),
                                  free=integer(cols[3]),health=printable(cols[4])))
                if cols[4]!='ONLINE':
                    alerts.append('ZFS 池状态为 '+str(printable(cols[4])))
    for md in sorted((SYS/'block').glob('md*/md')):
        count=integer(read_local(md/'degraded'))
        arrays.append(dict(name=md.parent.name,level=printable(read_local(md/'level')),
                           state=printable(read_local(md/'array_state')),missing=count))
        if count:
            alerts.append(md.parent.name+' 阵列缺少 %d 个成员'%count)
    mounts=[]
    for mount in ('/','/boot','/boot/efi'):
        if mount!='/' and not os.path.ismount(mount):
            continue
        try:
            usage=shutil.disk_usage(mount)
            mounts.append(dict(path=mount,total=usage.total,free=usage.free))
        except OSError:
            pass
    return dict(disks=disks,controllers=controllers,pools=pools,md=arrays,mounts=mounts,notes=notes,alerts=alerts)

def network_summary(pci):
    rows=[]
    routes=[]
    data=run_json(['ip','-j','-d','address','show'])
    if not isinstance(data,list):
        data=run_json(['ip','-j','address','show']) or []
    for item in data:
        name=item.get('ifname','')
        if not name or name=='lo' or '/' in name or name in ('.','..'):
            continue
        base=SYS/'class/net'/name
        physical=(base/'device').exists()
        if not physical and re.match(r'^(?:tap\d+i|veth|fwbr|fwpr|fwln|vnet\d+i|docker|virbr\d+-nic)',name):
            continue
        info=item.get('linkinfo') or {}
        kind=info.get('info_kind')
        ips=[]
        for addr in item.get('addr_info',[]):
            ip=clean_ip(addr.get('local'))
            if not ip or addr.get('scope')!='global':
                continue
            prefix=integer(addr.get('prefixlen'))
            ips.append(ip+('/'+str(prefix) if prefix is not None else ''))
        if not physical and kind not in ('bond','bridge','vrf','vlan','team') and not ips and not item.get('master'):
            continue
        rate=integer(read_local(base/'speed')) if physical or kind=='bond' else None
        if rate is not None and (rate<=0 or rate>=4294967295):
            rate=None
        driver=None
        bus=None
        if physical:
            try:
                bus=(base/'device').resolve(strict=True).name
                driver=(base/'device/driver').resolve(strict=True).name
            except (OSError,RuntimeError):
                pass
        attr=info.get('info_data') or {}
        suffix=(attr.get('mode') if kind=='bond' else attr.get('id') if kind=='vlan'
                else attr.get('table') if kind=='vrf' else None)
        rows.append(dict(name=printable(name),physical=physical,kind=kind or ('port' if physical else 'interface'),
                         mode=printable(suffix),master=printable(item.get('master')),mac=sane_mac(item.get('address')),
                         mtu=integer(item.get('mtu')),state=printable(item.get('operstate')),
                         driver=driver,pci=bus,model=pci.get(bus),speed_mbps=rate,addresses=ips))
    for version in ('-4','-6'):
        for route in run_json(['ip','-j',version,'route','show','default']) or []:
            if route.get('dev'):
                routes.append(dict(dev=printable(route.get('dev')),via=clean_ip(route.get('gateway')),
                                   family=version[-1],metric=integer(route.get('metric'))))
    return dict(links=sorted(rows,key=lambda r:(not r['physical'],r['name'])),default_routes=routes)

def hardware_info(detail):
    dmi={k:meaningful(read_local(SYS/'class/dmi/id'/k)) for k in DMI_KEYS}
    rc,virt=command(['systemd-detect-virt'],4)
    # A negative result is a detection result, not proof of physical ownership.
    env=printable(virt) if rc==0 else '未检测到虚拟化' if rc==1 and virt.strip()=='none' else '未确认'
    osname=None
    for line in read_local(OS_RELEASE).splitlines():
        if line.startswith('PRETTY_NAME='):
            osname=printable(line.partition('=')[2].strip('"\''))
    uptime=integer((read_local(PROC/'uptime') or '-').split()[0].split('.')[0])
    pci=pci_inventory() if detail else {}
    storage=storage_summary(detail,pci)
    network=network_summary(pci)
    ram=memory_summary(detail)
    cpu=cpu_summary()
    notes=list(storage['notes'])
    if detail and not ram['slots']:
        notes.append('未取得 DIMM 槽位数据，请核对 dmidecode 或固件提供的 SMBIOS。')
    if not dmi['product_name']:
        notes.append('未取得整机型号，检查 DMI 权限或虚拟化环境。')
    if not network['links']:
        notes.append('未取得网卡清单，请核对 iproute2。')
    return dict(dmi=dmi,os=osname,environment=env,boot='UEFI' if (SYS/'firmware/efi').is_dir()
                else '未见 EFI 目录',uptime_seconds=uptime,kernel=os.uname().release,
                cpu=cpu,memory=ram,storage=storage,network=network,notes=notes,alerts=storage['alerts'])

def add_smart(hw):
    """Optional local disk check. No self-tests, enabling SMART or RAID passthrough."""
    disks=hw['storage']['disks']
    missing=[]
    usable=shutil.which('smartctl',path=ENV['PATH'])
    started=time.monotonic()
    for disk in disks:
        name=disk['name']
        smart=disk['smart']={'state':'不可确认'}
        missing.append(name)
        if not usable:
            smart['state']='缺少 smartctl'
            continue
        if not re.fullmatch(r'(?:sd[a-z]+|nvme\d+n\d+|hd[a-z]+)',name) or disk['transport'] in ('iscsi','fc','fcoe','tcp','rdma','usb'):
            smart['state']='跳过非直连或不支持的设备'
            continue
        if time.monotonic()-started>45:
            smart['state']='读取超时，未继续'
            continue
        opts=[] if name.startswith('nvme') else ['-n','standby,3']
        rc,raw=command(['smartctl','-j','-H','-A',*opts,str(DEV/name)],7)
        if rc==3 and opts:
            smart['state']='待机，已跳过'
            continue
        try:
            info=json.loads(raw)
        except ValueError:
            continue
        if not isinstance(info,dict) or not isinstance(info.get('smartctl'),dict):
            continue
        status=integer(info['smartctl'].get('exit_status'))
        if status is None or status!=rc or status<0 or status>255:
            continue
        def obj(k):
            return info[k] if isinstance(info.get(k),dict) else {}
        passed=obj('smart_status').get('passed')
        nv=obj('nvme_smart_health_information_log')
        smart.update(temperature_c=integer(obj('temperature').get('current',nv.get('temperature'))),
                     power_on_hours=integer(obj('power_on_time').get('hours',nv.get('power_on_hours'))),
                     percentage_used=integer(nv.get('percentage_used')),media_errors=integer(nv.get('media_errors')),
                     critical_warning=integer(nv.get('critical_warning')))
        for entry in obj('ata_smart_attributes').get('table',[]) or []:
            if not isinstance(entry,dict) or not isinstance(entry.get('raw'),dict):
                continue
            field={5:'reallocated',197:'pending',198:'uncorrectable'}.get(entry.get('id'))
            if field:
                smart[field]=integer(entry['raw'].get('value'))
        if passed is False or status&0x18 or smart['critical_warning']:
            smart['state']='告警'
            hw['alerts'].append(name+' SMART 健康状态或关键阈值异常')
            missing.pop()
        elif passed is True and not status&7:
            smart['state']='PASSED'
            missing.pop()
        if any(smart.get(k,0) for k in ('pending','uncorrectable','media_errors','reallocated')) or (smart.get('percentage_used') or 0)>=100:
            hw['alerts'].append(name+' 介质错误、扇区计数或寿命指标需要复核')
    hw['storage']['smart_unconfirmed']=missing
    if missing:
        hw['notes'].append('SMART 未确认  '+' '.join(missing)+('。需要 smartmontools。' if not usable else '。核实待机、控制器支持及权限。'))

def smart_line(data):
    fields=['SMART '+data['state']]
    for k,label in [('temperature_c','%d °C'),('power_on_hours','通电 %d h'),('percentage_used','寿命已用 %d%%'),
                    ('media_errors','介质错误 %d'),('critical_warning','关键警告 %d'),
                    ('reallocated','重映射 %d'),('pending','待处理扇区 %d'),('uncorrectable','不可校正 %d')]:
        if data.get(k) is not None:
            fields.append(label%data[k])
    return join_fields(*fields)

def heading(title):
    print('\n━━ '+title+' ━━')

def print_machine(hw,detail,expand):
    d,c,m=hw['dmi'],hw['cpu'],hw['memory']
    ts=hw['uptime_seconds']
    uptime=('%d 天 %02d 小时 %02d 分'%(ts//86400,ts//3600%24,ts//60%60)) if ts is not None else None
    heading('服务器')
    print('  整机      '+join_fields(d['sys_vendor'],d['product_name'] or '型号未读到','SN '+show(d['product_serial'])))
    if detail:
        print('  主板      '+join_fields(d['board_vendor'],d['board_name'] or '型号未读到',d['board_version'],'SN '+show(d['board_serial'])))
        if d['chassis_asset_tag'] or d['chassis_serial']:
            print('  机箱      '+join_fields('SN '+show(d['chassis_serial']),'资产标签 '+show(d['chassis_asset_tag'])))
    print('  固件      '+join_fields(d['bios_vendor'],'BIOS '+show(d['bios_version']),d['bios_date'],hw['boot']))
    print('  系统      '+join_fields(hw['os'],hw['environment'],'已运行 '+uptime if uptime else None))
    print('  CPU       '+join_fields(c['model'],c['architecture']))
    print('  拓扑      '+join_fields('%s 路 / %s 核 / %s 线程'%(show(c['sockets']),show(c['cores']),show(c['threads'])),
                                  'NUMA 节点 '+str(c['numa']) if c['numa'] else None,c['virtualization']))
    print('  内存      '+join_fields('装机 '+binary_size(m['dimm_bytes']) if m['dimm_bytes'] else None,
                   '系统可见 '+binary_size(m['total']),'可用 '+binary_size(m['available']),
                   'Swap '+binary_size(m['swap'])))
    if m['slots']:
        print('  内存槽    '+join_fields('%d / %d 有模块记录'%(len(m['dimms']),m['slots']),*m['ecc']))
        groups=collections.Counter(join_fields(x['size'],x['type'],x['rate'],x['vendor'],x['model']) for x in m['dimms'])
        for desc,n in groups.items():
            print('            %d × %s'%(n,desc))
        if expand:
            for x in m['dimms']:
                print('            '+join_fields(x['slot'],x['size'],x['type'],x['rate'],x['model'],'SN '+show(x['serial'])))
    store=hw['storage']
    if not detail:
        count=sum(r['physical'] for r in hw['network']['links'])
        print('  设备      系统可见磁盘 %d 块  ·  本机设备端口 %d 个  ·  --inventory 查看详情'%(len(store['disks']),count))
        return
    heading('存储  /  系统可见磁盘 %d 块'%len(store['disks']))
    for desc in store['controllers']:
        print('  控制器    '+desc)
    for row in store['disks']:
        print('  %-10s%s'%(row['name'],join_fields(row['kind'],binary_size(row['bytes']),row['model'],
                                'SN '+show(row['serial']),row['transport'] if row['kind']!='NVMe' else None)))
        if row.get('smart'):
            print('            '+smart_line(row['smart']))
    for item in store['pools']:
        print('  ZFS       '+join_fields(item['name'],item['health'],'容量 '+binary_size(item['size']),
                                     '空闲 '+binary_size(item['free'])))
    for arr in store['md']:
        print('  MD RAID   '+join_fields(arr['name'],arr['level'],arr['state'],'缺失 '+show(arr['missing'])))
    for fs in store['mounts']:
        print('  %-10s空闲 %s / %s'%(fs['path'],binary_size(fs['free']),binary_size(fs['total'])))
    heading('网卡与管理网络')
    for row in hw['network']['links']:
        rate=row['speed_mbps']
        rate=('%g Gbps'%(rate/1000) if rate>=1000 else '%d Mbps'%rate) if rate else None
        head=('设备端口' if row['physical'] else row['kind'])+(' '+row['mode'] if row['mode'] else '')
        print('  %-12s%s'%(row['name'],join_fields(head,row['state'],rate,
              'MTU '+str(row['mtu']) if row['mtu'] else None,row['mac'],
              '上联 '+row['master'] if row['master'] else None)))
        if row['model'] or row['driver']:
            print('              '+join_fields(row['driver'],row['model']))
        if row['addresses']:
            print('              '+ '  '.join(row['addresses']))
    for row in hw['network']['default_routes']:
        print('  默认路由    '+join_fields('IPv'+row['family'],row['via'] or '直连',row['dev']))

def print_bmc(b,expand=False):
    heading('带外管理  /  本地 IPMI')
    print('  IPMI IP   '+('  '.join(x['ip']+' ('+x['source']+')' for x in b['addresses']) or show(b['note'])))
    if b['deep'] or b['device']:
        print('  采集      '+join_fields('ipmitool -I open' if b['available'] else 'ipmitool 缺失',
                                       b['device'] or '未见本地设备','未测试远程可达性'))
    for lan in b['lan']:
        ch=str(lan['channel']) if lan['channel'] is not None else '默认'
        print('  LAN %-6s%s'%(ch,join_fields(lan['ip'] or '未取得有效 IPv4',state_label(lan['source']),
                           '掩码 '+show(lan['netmask']),'网关 '+show(lan['gateway']))))
        print('            '+join_fields('MAC '+show(lan['mac']),'VLAN '+state_label(lan['vlan'])))
    if b['discovery_partial']:
        print('  提示      部分通道未能确认，可指定 --ipmi-channel N 复查。')
    mc,cs,fru=b['controller'],b['chassis'],b['fru']
    if mc:
        print('  控制器    '+join_fields(mc.get('Manufacturer Name') or mc.get('Manufacturer ID'),
              mc.get('Product Name') or mc.get('Product ID'),'固件 '+show(mc.get('Firmware Revision')),
              'IPMI '+show(mc.get('IPMI Version'))))
    if not b['deep']:
        return
    if fru:
        print('  FRU 0     '+join_fields(fru.get('Product Manufacturer') or fru.get('Board Mfg'),
              fru.get('Product Name') or fru.get('Board Product'),
              '产品 SN '+show(fru.get('Product Serial') or fru.get('Chassis Serial'))))
        if fru.get('Board Product') or fru.get('Board Serial'):
            print('            '+join_fields(fru.get('Board Product'),fru.get('Board Part Number'),
                  '主板 SN '+show(fru.get('Board Serial'))))
    if cs or b['watts'] is not None:
        print('  供电      '+join_fields('电源 '+state_label(cs.get('System Power')),
              '来电策略 '+state_label(cs.get('Power Restore Policy')),
              '瞬时功耗 '+str(b['watts'])+' W' if b['watts'] is not None else '功耗未读到'))
        print('  机箱      '+join_fields('电源故障 '+state_label(cs.get('Main Power Fault')),
              '散热故障 '+state_label(cs.get('Cooling/Fan Fault')),'硬盘故障 '+state_label(cs.get('Drive Fault'))))
    sensors=b['sensors']
    if sensors:
        nbad=sum(s['alert'] for s in sensors)
        unknown=sum(not s['alert'] and s['state']!='ok' for s in sensors)
        print('  传感器    共 %d 项  ·  已识别告警 %d 项  ·  无读数或状态待核实 %d 项'%(len(sensors),nbad,unknown))
        if expand:
            for s in sensors:
                print('            '+join_fields(s['name'],s['state'],s['reading']))
        else:
            for group,title in [('temperature','温度'),('fan','风扇'),('power','电源')]:
                values=[x for x in sensors if x['group']==group and x['reading'] and x['state'] not in ('ns','na','n/a')]
                for start in range(0,min(6,len(values)),2):
                    line='  '+title+'      ' if not start else '            '
                    print(line+join_fields(*(x['name']+' '+x['reading'].replace('degrees C','°C') for x in values[start:start+2])))
                if len(values)>6:
                    print('            另有 %d 项，--all 查看全部。'%(len(values)-6))
    if b['sel']:
        print('  SEL       '+join_fields('历史事件 '+show(b['sel'].get('Entries'))+' 条',
                '已用 '+show(b['sel'].get('Percent Used')),'日志溢出 '+state_label(b['sel'].get('Overflow'))))
    if b['events']:
        print('  近期事件  按 BMC 原始时间显示，历史事件不计入当前告警。')
        for event in b['events']:
            print('            '+event)
    if b['unavailable'] and (b['available'] or b['addresses']):
        print('  未取得    '+'、'.join(b['unavailable']))
    for alert in b['alerts']:
        print('  告警      '+alert)

def print_net(info):
    version=info.get('pve_version')
    print(join_fields('节点 '+info['node'],'PVE '+version if version else None,
                      '内核 '+info.get('kernel',os.uname().release),info.get('sampled_at')))
    if info.get('redacted'):
        print('已隐藏主机名、管理地址、MAC、序列号、资产标签及 SEL 事件正文。')
    mgmt=info.get('management')
    if mgmt and mgmt['selected']:
        print('管理 IP  %(ip)s  ·  %(interface)s  ·  %(source)s' % mgmt['selected'])
        if mgmt['url']:
            print('管理面板  '+mgmt['url']+'  （未测试远程可达性）')
        if len(mgmt['candidates'])>1:
            print('其他候选  '+'  '.join(x['ip']+' ('+x['source']+')' for x in mgmt['candidates'][1:6]))
    elif mgmt:
        options=' '.join(list(mgmt['other_local_addresses'])[:10])
        print('管理 IP  未确认，请用 --mgmt-ip 指定。'+('可见地址  '+options if options else ''))
    if info.get('hardware'):
        hw=info['hardware']
        print_machine(hw,info.get('detail',False),info.get('expand',False))
        for note in hw['notes']:
            print('  提示      '+note)
        for alert in hw['alerts']:
            print('  告警      '+alert)
    print_bmc(info['ipmi'],info.get('expand',False))
    sys.stdout.flush()

def redact_inventory(info):
    # Limited to the two inventory modes, with a known schema. Do not pretend
    # to anonymise arbitrary vendor-supplied names or user-defined interfaces.
    token='[隐藏]'
    info['redacted']=True
    info['node']=token
    mgmt=info.get('management')
    if mgmt:
        mgmt['url']=None
        mgmt['other_local_addresses']={}
        for item in mgmt['candidates']:
            item['ip']=token
        if mgmt['selected']:
            mgmt['selected']['ip']=token
    b=info['ipmi']
    for address in b['addresses']:
        address['ip']=token
    for lan in b['lan']:
        for key in ('ip','mac','gateway','netmask'):
            if lan.get(key):
                lan[key]=token
    for key in b['fru']:
        if 'Serial' in key or 'Asset Tag' in key:
            b['fru'][key]=token
    b['events']=[]
    hw=info.get('hardware')
    if hw:
        for key in hw['dmi']:
            if (key.endswith('_serial') or key.endswith('_asset_tag')) and hw['dmi'][key]:
                hw['dmi'][key]=token
        for row in hw['network']['links']:
            if row['mac']:
                row['mac']=token
            row['addresses']=[token] if row['addresses'] else []
        for row in hw['network']['default_routes']:
            if row['via']:
                row['via']=token
        for row in hw['storage']['disks']+hw['memory']['dimms']:
            if row['serial']:
                row['serial']=token
        for pool in hw['storage']['pools']:
            pool['name']=token

def inventory_report(args):
    # Independent of PVE, quorum, APT and FRR. A broken/unavailable package
    # database must not prevent BMC access on an otherwise running Linux host.
    info=dict(node=printable(socket.gethostname()),kernel=os.uname().release,
              sampled_at=now_iso(),pve_version=None,detail=True,expand=args.all)
    if args.inventory:
        if shutil.which('dpkg-query',path=ENV['PATH']):
            rc,pve=command(['dpkg-query','-W','-f=${Status}\\t${Version}',MANAGER],6)
            if not rc and ' ok installed\t' in pve:
                info['pve_version']=printable(pve.split('\t')[-1])
        info['management']=management(args.mgmt_ip,pve=bool(info['pve_version']))
        info['hardware']=hardware_info(True)
        if args.smart:
            add_smart(info['hardware'])
    info['ipmi']=ipmi(args.ipmi_channel,deep=True)
    b=info['ipmi']
    review=[]
    if os.geteuid()!=0:
        review.append('非 root 运行，部分硬件数据可能受限')
    if not b['addresses']:
        review.append('BMC IPv4 未确认')
    if not b['controller'] or not b['chassis'] or not b['sensors']:
        review.append('BMC 控制器、机箱或传感器数据不完整')
    elif not any(x['state']=='ok' or x['alert'] for x in b['sensors']):
        review.append('传感器状态无法确认')
    if b['discovery_partial']:
        review.append('部分 LAN 通道未确认')
    if b['alerts']:
        review.append('存在 IPMI 告警')
    if args.inventory:
        hw=info['hardware']
        if not info['management']['selected']:
            review.append('管理 IP 未确认')
        if hw['alerts']:
            review.append('存储存在告警')
        if hw['storage'].get('smart_unconfirmed'):
            review.append('部分设备未取得 SMART 数据')
        if not hw['cpu']['threads'] or not hw['memory']['total'] or not hw['storage']['disks']:
            review.append('CPU、内存或磁盘信息不完整')
    if args.redact:
        redact_inventory(info)
    rc=2 if review else 0
    result=dict(schema_version=2,scope='server-inventory' if args.inventory else 'ipmi-only',
                identity=info,issues=review,exit_code=rc)
    if args.json:
        print(json.dumps(result,ensure_ascii=False,indent=2))
    else:
        print_net(info)
        print('\n只读采集  '+('需核实  '+'、'.join(review) if review else '主要项目已采集')+'  [exit %d]'%rc)
    return rc

# FRR integrated configuration. See https://docs.frrouting.org/en/latest/vtysh.html
# No running configuration or CLI output containing secrets is printed or put in JSON.
def file_text(path):
    try:
        return path.read_text(encoding='utf-8',errors='replace')
    except FileNotFoundError:
        return ''

def private_write(path,data):
    with path.open('xb') as f:
        os.fchmod(f.fileno(),0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def frr_archive(run, filename):
    if not FROOT.is_dir():
        return
    must(not FROOT.is_symlink(),'FRR 配置目录是链接，请先核实实际路径。')
    with tarfile.open(run/filename,'x:gz',dereference=False) as arc:
        arc.add(FROOT,arcname='etc/frr')
    os.chmod(run/filename,0o600)

def frr_peers():
    tree = run_json(['vtysh','-c','show bgp vrf all summary json'])
    if not isinstance(tree,dict):
        return None
    established = set()
    groups = 0
    def inspect(d, path):
        nonlocal groups
        if not isinstance(d,dict):
            return
        for name,value in d.items():
            if name=='peers' and isinstance(value,dict):
                groups+=1
                for peer,entry in value.items():
                    if isinstance(entry,dict) and entry.get('state')=='Established':
                        tag = '/'.join(path+[peer]).encode()
                        established.add(hashlib.sha256(tag).hexdigest())
            elif isinstance(value,dict):
                inspect(value, path+[name])
    inspect(tree,[])
    return sorted(established) if groups else None

def frr_status():
    present = FROOT.exists() or bool(shutil.which('vtysh',path=ENV['PATH']))
    rc, service = command(['systemctl','is-active','frr.service'],10)
    base = dict(mode='ABSENT',service=service.strip() or 'unknown',daemons=[],missing=[],
                peer_keys=None,established=None,notes=[])
    if not present and service.strip() not in ('active','failed','activating'):
        return base
    daemon_file=file_text(FROOT/'daemons')
    disk=file_text(FROOT/'frr.conf')
    vcfg=file_text(FROOT/'vtysh.conf')
    expected={'zebra','staticd'}
    expected.update(re.findall(r'''(?mi)^\s*([a-z0-9]+d)\s*=\s*["']?(?:yes|1|true)["']?\s*(?:#.*)?$''',
                               daemon_file))
    for proto, daemon in [('bgp','bgpd'),('ospf','ospfd'),('ospf6','ospf6d'),('isis','isisd'),
                          ('rip','ripd'),('ripng','ripngd'),('eigrp','eigrpd')]:
        if re.search(r'(?m)^router\s+'+proto+r'\b',disk):
            expected.add(daemon)
    code, names=command(['vtysh','-c','show daemons'],12)
    alive = sorted(set(re.findall(r'\b(?:zebra|watchfrr|[a-z0-9]+d)\b',names))) if not code else []
    base['daemons']=alive
    if list(FROOT.glob('*/daemons')):
        base['mode']='UNSAFE'
        base['notes'].append('存在 FRR 独立 pathspace，请分别检查保存，避免只写默认实例。')
        return base
    if not alive and service.strip()=='inactive':
        base['mode']='INACTIVE'
        base['notes'].append('FRR 未运行，仅备份现有磁盘配置，不写空配置。')
        return base
    base['missing']=sorted(expected - set(alive))
    if not alive or base['missing'] or service.strip() in ('failed','activating','deactivating'):
        base['mode']='UNSAFE'
        base['notes'].append('FRR 不完整或无法读取，已阻止覆盖和升级。检查 systemctl status frr 和 vtysh -c "show daemons"。')
        return base
    if 'bgpd' in alive:
        base['peer_keys']=frr_peers()
        if base['peer_keys'] is not None:
            base['established']=len(base['peer_keys'])
        else:
            base['notes'].append('未读到 BGP 邻居的结构化数据，无法自动对比维护前后的会话。')
    _,startup=command(['systemctl','is-enabled','frr.service'],10)
    base['startup']=startup.strip() or 'unknown'
    if base['startup'] in ('disabled','masked','masked-runtime','enabled-runtime'):
        base['notes'].append('FRR 目前在运行，请在重启前确认 FRR 开机启动方式。')
    managed = ((FROOT/'frr.conf.local').exists() or
               bool(re.search(r'(?im)^[!#].*(?:generated.*(?:pve|proxmox)|(?:pve|proxmox).*generated)',disk)) or
               any(file_text(PVE/'sdn'/n).strip() for n in ('fabrics.cfg','controllers.cfg')))
    split = bool(re.search(r'(?mi)^\s*no\s+service\s+integrated-vtysh-config\s*$',vcfg)) or (
        not (FROOT/'frr.conf').is_file() and
        not re.search(r'(?mi)^\s*service\s+integrated-vtysh-config\s*$',vcfg))
    if managed or split or (FROOT/'frr.conf').is_symlink():
        base['mode']='SNAPSHOT_ONLY'
        base['notes'].append('疑似 SDN 托管、分文件或符号链接。单独导出运行配置，保留原启动配置，需核对持久化。')
    else:
        base['mode']='INTEGRATED'
    return base

def config_lines(contents):
    return {s.strip() for s in contents.splitlines()
            if s.strip() and not s.strip().startswith(('!','#','Building configuration','Current configuration','%'))
            and s.strip() not in ('end','exit','exit-address-family')}

def save_frr(run, state):
    mode=state['mode']
    if mode=='ABSENT':
        return 'NOT_INSTALLED'
    frr_archive(run,'frr-before.tar.gz')
    must(mode!='UNSAFE','FRR 未通过完整性检查，未写入配置，未执行包升级。')
    if mode=='INACTIVE':
        return 'DISK_ONLY'
    rc, live=command(['vtysh','-c','show running-config'],60)
    must(rc==0 and config_lines(live) and not re.search(
        r'(?mi)^\s*%\s*(?:unknown|error|failed|can.t|could not|warning)',live),
        '无法取得完整的 FRR 运行配置，停止更新。')
    private_write(run/'frr-running.txt',live.encode())
    if mode=='SNAPSHOT_ONLY':
        return 'SNAPSHOT_ONLY'
    # Refuse to save a config that lost entire routing processes during collection.
    wanted=config_lines(live)
    old=config_lines(file_text(FROOT/'frr.conf'))
    must(not [v for v in old-wanted if v.startswith('router ')],
         '磁盘上有运行配置未包含的 router 段，已备份但未覆盖，请确认它是否被有意删除。')
    again=frr_status()
    must(again['mode']=='INTEGRATED' and again['daemons']==state['daemons'],
         'FRR 进程在采集期间改变，未覆盖配置。')
    rc, result=command(['vtysh','-w'],90)
    must(not rc and not re.search(r'(?im)^(?:%\s*)?(?:failed|error|can.t|could not|warning)\b',result),
         'vtysh -w 保存失败，请检查备份和 FRR 磁盘配置。未开始升级。')
    saved = config_lines(file_text(FROOT/'frr.conf'))
    verify = {v for v in wanted if not v.startswith(('frr version ','frr defaults ','hostname ',
                                                        'service integrated-vtysh-config'))}
    must(saved and not (verify-saved),'FRR 写入后关键配置行不一致，停止升级。请核实运行副本与备份。')
    frr_archive(run,'frr-saved.tar.gz')
    return 'SAVED_VERIFIED'

def startup_hash():
    cfg=FROOT/'frr.conf'
    return hashlib.sha256(cfg.read_bytes()).hexdigest() if cfg.is_file() else None

def version_major(ver):
    m=re.match(r'^(?:\d+:)?(\d+)(?:\.|$)',ver or '')
    return int(m[1]) if m else None

def candidate_versions(names):
    rc, text=command(['apt-cache',*CACHE_OFF,'policy',*names],90)
    must(rc==0,'APT 无法读取候选版本。')
    result={}
    name=None
    for line in text.splitlines():
        if line and not line[0].isspace():
            name=line.partition(':')[0]
            if name in names:
                result[name]={'current':None,'candidate':None,'repository':False}
        elif name in result:
            m=re.match(r'\s+(Installed|Candidate):\s+(\S+)',line)
            if m and m[2]!='(none)':
                result[name]['current' if m[1]=='Installed' else 'candidate']=m[2]
            if re.match(r'^\s+-?\d+\s+\S+',line) and '/var/lib/dpkg/status' not in line and ' Packages' in line:
                result[name]['repository']=True
    return result

def parse_simulation(text):
    summary=re.search(r'(?m)^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded',text)
    must(summary,'未识别 APT 模拟结果，停止自动更新。请检查 apt-get -s dist-upgrade。')
    up, add, remove, keep=map(int,summary.groups())
    items={}
    removals=[]
    for line in text.splitlines():
        m=re.match(r'^Inst (\S+)(?: \[([^\]]+)\])? \((\S+)',line)
        if m:
            name,old,ver=m.groups()
            must(PKG_RE.fullmatch(name) and VER_RE.fullmatch(ver),'未识别待更新的包名或版本。')
            items[name]={'from':old,'to':ver}
        elif line.startswith(('Remv ','Purg ')):
            removals.append(line.split()[1])
    must(len(items)==up+add,'APT 计划条目和总数不一致，请人工检查。')
    return dict(upgrades=up,new=add,removals=remove,remove_names=removals,kept=keep,changes=items)

def simulate(args):
    rc,out=command(['apt-get',*CACHE_OFF,'-s',*args],150)
    must(rc==0,'APT 模拟失败，请运行 apt-get -s '+' '.join(args)+' 检查依赖。')
    return parse_simulation(out)

def check_plan(plan, major, deb):
    reasons=[]
    if plan['removals'] or plan['remove_names']:
        reasons.append('计划删除软件包，自动更新已禁止删除。请检查 apt-get -s dist-upgrade。')
    for name,change in plan['changes'].items():
        plain=name.split(':')[0]
        if change['from'] and compare(change['to'],'lt',change['from']):
            reasons.append('检测到降级计划 '+name)
        expected={MANAGER:major,'proxmox-ve':major,'base-files':deb}.get(plain)
        if expected and version_major(change['to'])!=expected:
            reasons.append('检测到跨主版本更新 '+name)
    return reasons

# Only these distribution tools can be added automatically. Don't install
# FRR, a storage stack, a vendor BMC agent or CPU microcode on a guess.
PROBE_PACKAGES={
    'ipmitool':('ipmitool',), 'dmidecode':('dmidecode',), 'pciutils':('lspci',),
    'smartmontools':('smartctl',),'iproute2':('ip','ss'),'util-linux':('lsblk','lscpu'),
    'kmod':('modprobe',)
}
KEY_PACKAGES=[
    'proxmox-ve',MANAGER,'qemu-server',KVM,'pve-cluster','pve-ha-manager','pve-container',
    'proxmox-default-kernel','proxmox-kernel-helper','pve-firmware','intel-microcode','amd64-microcode',
    API,NET,'ifupdown2','corosync','frr','frr-pythontools','pve-firewall','proxmox-firewall',
    'libpve-storage-perl','zfsutils-linux','ceph-common','lvm2','openvswitch-switch',
    'base-files','systemd','openssl','python3','apt','dpkg',*PROBE_PACKAGES]
VERSION_PORTABLE={MANAGER,'proxmox-ve','qemu-server','proxmox-default-kernel',KVM,API,NET,'frr',*PROBE_PACKAGES}

def version_keys(extra=()):
    names=list(KEY_PACKAGES)
    rel=os.uname().release
    series=re.match(r'(\d+\.\d+)\.',rel)
    if series:
        names.append('proxmox-kernel-'+series[1])
    if rel.endswith('-pve') and VER_RE.fullmatch(rel):
        names.extend(['proxmox-kernel-'+rel+'-signed','proxmox-kernel-'+rel,'pve-kernel-'+rel])
    try:
        for entry in sorted(BOOT.glob('vmlinuz-*-pve')):
            rel=entry.name.removeprefix('vmlinuz-')
            if re.fullmatch(r'\d+\.\d+\.\d+-\d+(?:-bpo\d+)?-pve',rel):
                names.extend(['proxmox-kernel-'+rel+'-signed','proxmox-kernel-'+rel,'pve-kernel-'+rel])
    except OSError:
        pass
    for name in extra:
        if PKG_RE.fullmatch(name) and image_release(name):
            names.append(name)
    return list(dict.fromkeys(names))

def needed_tools():
    missing={}
    for package,programs in PROBE_PACKAGES.items():
        absent=[x for x in programs if not shutil.which(x,path=ENV['PATH'])]
        if absent:
            missing[package]=absent
    return missing

def inspect_tools(apt,enabled,simulate_install):
    missing=needed_tools()
    result=dict(automatic=enabled,missing=missing,install=[],plan=None,problems=[])
    if not enabled or not missing:
        return result
    for name in missing:
        ref=apt['versions'].get(name,{})
        if name in apt['holds']:
            result['problems'].append(name+' 已被锁定，不会自动解锁。')
        elif ref.get('current'):
            result['problems'].append(name+' 已安装但命令缺失，请检查安装完整性。')
        elif not ref.get('repository') or not ref.get('candidate'):
            result['problems'].append(name+' 缺少可用的 APT 候选版本，请检查 Debian 仓库。')
        else:
            result['install'].append(name)
    if simulate_install and result['install'] and not result['problems'] and not apt['blockers']:
        proposed=simulate(['--no-install-recommends','install',*result['install']])
        result['plan']=proposed
        result['problems'].extend(check_plan(proposed,version_major(apt['versions'][MANAGER]['current']),apt['debian']))
        planned={k.split(':')[0] for k in proposed['changes']}
        omitted=sorted(set(result['install'])-planned)
        if omitted:
            result['problems'].append('模拟计划未包括所需工具 '+' '.join(omitted))
        held=sorted(set(apt['holds']) & planned)
        if held:
            result['problems'].append('安装工具涉及锁定包 '+' '.join(held))
    return result

def install_tools(run,tools):
    if not tools['install']:
        return
    must(tools['plan'] and not tools['problems'],'未通过工具安装计划检查。')
    say('补装巡检工具  '+' '.join(tools['install']))
    run_apt([*APT_APPLY,'--no-install-recommends','install',*tools['install']],run)
    failed=sorted(set(tools['install']) & set(needed_tools()))
    must(not failed,'工具安装后仍缺少命令  '+' '.join(failed))

def version_table(versions,last,expanded=False):
    old=(last or {}).get('plan_before',{}).get('versions',{})
    rows=[]
    for name in dict.fromkeys([*KEY_PACKAGES,*versions,*old]):
        current=versions.get(name,{})
        prior=old.get(name,{})
        a=prior.get('current')
        b=current.get('current')
        candidate=current.get('candidate')
        if not (a or b or name in VERSION_PORTABLE or (expanded and candidate)):
            continue
        if name not in old:
            before='未记录'
        else:
            before=a or '未安装'
        if name not in versions:
            status='无缓存记录'
        elif not b:
            status='未安装' if not a else '现未安装'
        elif not current.get('repository'):
            status='未见源版本'
        elif not candidate:
            status='无候选版'
        elif b==candidate:
            status='已匹配'
        else:
            status='候选不同'
        if b and name in old and a!=b:
            status=('新装' if not a else '变更')+' / '+status
        rows.append(dict(name=name,before=before,current=b,candidate=candidate,
                         repository=bool(current.get('repository')),status=status))
    return dict(kernel=os.uname().release,debian=file_text(DEBIAN_VER).strip() or None,
                baseline=(last or {}).get('started') if old else None,packages=rows)

def show_versions(table):
    heading('软件版本  /  Debian '+show(table['debian'])+'  ·  运行内核 '+table['kernel'])
    base=table['baseline']
    if base:
        print('  更新前一列取自 '+base+' 的维护记录。')
    print('  %-39s  %s%s'%( '包名','更新前               ' if base else '', '当前安装             APT 候选             结果'))
    for r in table['packages']:
        print('  %-40s %s%-20s %-20s %s'%(r['name'],('%-20s '%r['before']) if base else '',
              r['current'] or '-',r['candidate'] or '-',r['status']))
    print('  候选版本取决于 APT 当前索引、源及优先级。包版本不代表旧进程已经替换。')

def versions_only(args):
    values=candidate_versions(version_keys())
    last=prior() if os.geteuid()==0 else None
    table=version_table(values,last,args.all)
    result=dict(scope='versions',source='local-cache',versions=table,
                tools_missing=needed_tools(),exit_code=0 if values else 2)
    if args.json:
        print(json.dumps(result,ensure_ascii=False,indent=2))
    else:
        show_versions(table)
        print('  使用本机缓存，未刷新索引。需要刷新并预演时请用 --plan。')
        if not values:
            print('  未取得本机软件包数据，请核实 dpkg 和 APT 索引。')
        if result['tools_missing']:
            print('  巡检工具待补装  '+' '.join(result['tools_missing']))
    return result['exit_code']


def apt_status(pve_version):
    major=version_major(pve_version)
    deb=version_major(file_text(DEBIAN_VER).strip())
    rc,audit_msg=command(['dpkg','--audit'])
    broken = rc!=0 or bool(audit_msg.strip())
    rc,raw_holds=command(['apt-mark',*CACHE_OFF,'showhold'],60)
    must(not rc,'无法检测 APT 锁定包。')
    holds=sorted(set(line for line in raw_holds.splitlines() if PKG_RE.fullmatch(line)))
    versions=candidate_versions(version_keys())
    reasons=[]
    if broken:
        reasons.append('dpkg --audit 发现异常，请先检查包配置。')
    if (major,deb) not in ((8,12),(9,13)):
        reasons.append('仅支持 PVE 8 / Debian 12 与 PVE 9 / Debian 13 同代更新。')
    for package,expected in [(MANAGER,major),('proxmox-ve',major),('base-files',deb)]:
        candidate=versions.get(package,{}).get('candidate')
        if candidate and version_major(candidate)!=expected:
            reasons.append(package+' 候选主版本与现有系统不符。')
    if not versions.get(MANAGER,{}).get('repository'):
        reasons.append('APT 索引中未见 pve-manager 仓库版本，需核实 PVE 源。')
    if not versions.get('base-files',{}).get('repository'):
        reasons.append('APT 索引中未见 base-files 仓库版本，需核实 Debian 主仓库。')
    rc,origins=command(['apt-cache',*CACHE_OFF,'policy'],90)
    must(not rc,'无法检查当前 APT 仓库发行版。')
    codename={12:'bookworm',13:'trixie'}.get(deb)
    for line in origins.splitlines():
        if not line.strip().startswith('release '):
            continue
        fields=dict(x.split('=',1) for x in line.strip()[8:].split(',') if '=' in x)
        origin=fields.get('o','').lower()
        suite=fields.get('n','').lower()
        if codename and (origin=='debian' or 'proxmox' in origin) and suite and suite.split('-')[0]!=codename:
            reasons.append('检测到不同发行版的 Debian / Proxmox 软件源，请先核实 apt-cache policy。')
    plan=simulate(['dist-upgrade'])
    reasons.extend(check_plan(plan,major,deb))
    rc,ls=command(['apt',*CACHE_OFF,'list','--upgradable'],90)
    must(not rc,'无法复核可更新包清单。')
    remaining=sorted(set(m[1] for line in ls.splitlines()
                         if (m:=re.match(r'^([a-z0-9][a-z0-9.+:-]*)/',line))))
    for name,d in versions.items():
        if d['current'] and d['candidate'] and compare(d['candidate'],'gt',d['current']) and name not in remaining:
            remaining.append(name)
    return dict(plan=plan,dpkg_clean=not broken,holds=holds,upgradable=remaining,
                versions=versions,blockers=sorted(set(reasons)),debian=deb)

def pending(apt):
    p=apt['plan']
    return bool(p['upgrades'] or p['new'] or p['removals'] or p['kept'] or apt['upgradable'])

def run_apt(args,run=None):
    # Avoid a package transaction being terminated by a generic short probe timeout.
    # Do not stream maintainer-script output or repository credentials into JSON.
    writable_log=(run/'apt.log').open('ab') if run else open(os.devnull,'wb')
    with writable_log as log:
        if run:
            os.fchmod(log.fileno(),0o600)
        proc=subprocess.Popen(args, env=APTENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, umask=0o022)
        count=0
        for line in proc.stdout:
            log.write(line)
            if line.startswith(b'Setting up '):
                count+=1
                if count%20==0:
                    say('已配置 %d 个包，等待 APT 完成。'%count)
        code=proc.wait()
    must(code==0,'APT 失败，退出码 %d。'%code+('日志 '+str(run/'apt.log') if run else '请核对 apt-get update 和所有软件源。'))

def refresh_apt(run=None):
    say('正在刷新所有已配置的 APT 索引。')
    run_apt(['apt-get','-o','APT::Update::Error-Mode=any','-o','Acquire::Retries=1',
             '-o','Acquire::http::Timeout=25','-o','Acquire::https::Timeout=25',
             '-o','DPkg::Lock::Timeout=60','update'],run)

def prepare_ipmi():
    must(shutil.which('ipmitool',path=ENV['PATH']),'--setup-ipmi 需要 ipmitool，请允许自动补装工具。')
    for module in ['ipmi_devintf','ipmi_si']:
        if any((DEV/name).exists() for name in ('ipmi0','ipmi/0','ipmidev/0')):
            break
        command(['modprobe',module],15)

def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')

def get_boot():
    return (PROC/'sys/kernel/random/boot_id').read_text().strip()

def secure_dir():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    st=ROOT.lstat()
    must(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_mode & 0o077==0,
         '本地记录目录必须是 root 私有目录，权限 0700。')

def checkpoint(state,run):
    payload=(json.dumps(state,ensure_ascii=False,indent=2)+'\n').encode()
    for path in (run/'status.json',ROOT/'last-update.json'):
        tmp=path.parent/('.tmp-'+os.urandom(8).hex())
        private_write(tmp,payload)
        os.replace(tmp,path)

def prior():
    path=ROOT/'last-update.json'
    if not path.exists():
        return None
    s=path.lstat()
    must(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<8*1024**2,
         '上次更新记录不是有效的 root 私有文件。')
    data=json.loads(path.read_text())
    must(isinstance(data,dict) and data.get('node')==socket.gethostname()
         and data.get('format')==1 and data.get('boot_id'),'上次记录无法识别或属于其他节点。')
    return data

def net_inventory(args,snap,quick=False):
    detail=not (quick or args.summary or args.save_frr)
    info=dict(node=socket.gethostname(),pve_version=snap[MANAGER]['version'],kernel=os.uname().release,
              sampled_at=now_iso(),management=management(args.mgmt_ip),detail=detail,expand=args.all)
    info['ipmi']=ipmi(args.ipmi_channel,deep=detail)
    if detail:
        info['hardware']=hardware_info(True)
        if args.smart:
            add_smart(info['hardware'])
    return info

def vm_baseline():
    problems=[]
    live,stopped,conflicts=inventory(problems)
    return dict(active=sorted(v for v,pid in live.items() if pid>0 and v not in conflicts),
                stopped=stopped,complete=not (problems or conflicts or any(not pid for pid in live.values())))

def onboot_check(vms):
    # Report the main section only. HA or a separate orchestrator can also start a guest.
    missing=[]
    unreadable=[]
    for vmid in vms:
        conf=PVE/'local'/'qemu-server'/(str(vmid)+'.conf')
        try:
            text=conf.read_text(encoding='utf-8',errors='replace')
        except OSError:
            unreadable.append(vmid)
            continue
        active=re.split(r'(?m)^\s*\[',text,maxsplit=1)[0]
        if not re.search(r'(?mi)^onboot:\s*(?:1|yes|on|true)\s*$',active):
            missing.append(vmid)
    return dict(without_onboot=missing,unreadable=unreadable)

def update_transaction(args, info):
    secure_dir()
    lock_path=ROOT/'node.lock'
    with lock_path.open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked('另一个维护任务仍在执行，未取得本地锁。')
        run=Path(tempfile.mkdtemp(prefix=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-'),dir=ROOT))
        state=dict(format=1,node=info['node'],started=now_iso(),boot_id=get_boot(),
                   kernel_before=os.uname().release,pve_before=info['pve_version'],
                   directory=str(run),phase='PREPARING',frr_save='PENDING',error=None)
        verbose = args.all or args.cves or getattr(args,'details',False)
        if verbose:
            say('本次私有记录目录  '+str(run))
        try:
            if not args.save_frr:
                checkpoint(state,run)
                refresh_apt(run)
                plan=apt_status(info['pve_version'])
                state['plan_before']=plan
                must(not plan['blockers'],' '.join(plan['blockers']))
                tools=inspect_tools(plan,not args.no_install_tools,True)
                state['tool_install']=tools
                must(not tools['problems'],' '.join(tools['problems']))
                if tools['install'] and verbose:
                    say('已模拟工具安装  '+' '.join(tools['install']))
                p=plan['plan']
                say('升级 %d 个包，新增 %d 个包，保留 %d 个包。'%(p['upgrades'],p['new'],p['kept']))
                if any(k.split(':')[0] in ('frr','ifupdown2','openvswitch-switch','systemd','pve-cluster',
                                           'corosync') for k in p['changes']):
                    say('计划涉及网络或集群组件，包维护脚本可能重启服务。')
                state['vm_before']=vm_baseline()
            state['phase']='FRR_BACKUP'
            state['frr_before']=frr_status()
            if not args.save_frr:
                checkpoint(state,run)
            state['frr_save']=save_frr(run,state['frr_before'])
            if state['frr_save']=='SAVED_VERIFIED':
                state['frr_saved_sha256']=startup_hash()
                must(state['frr_saved_sha256'],'保存后无法核实 FRR 启动配置，停止更新。')
            if verbose or state['frr_save'] not in ('SAVED_VERIFIED','NOT_INSTALLED'):
                say('FRR  '+state['frr_save'])
            if args.save_frr:
                state['phase']='BACKUP_DONE'
                state['finished']=now_iso()
                private_write(run/'status.json',json.dumps(state,ensure_ascii=False,indent=2).encode())
                return state
            state['phase']='INSTALLING'
            state['planned_targets']={k:v['to'] for k,v in plan['plan']['changes'].items()}
            if tools['plan']:
                state['planned_targets'].update({k:v['to'] for k,v in tools['plan']['changes'].items()})
            checkpoint(state,run)
            install_tools(run,tools)
            if args.setup_ipmi:
                prepare_ipmi()
                info['ipmi']=ipmi(args.ipmi_channel)
            # Re-simulate right before applying. Never replace repositories, unhold
            # packages, run autoremove or accept removal of PVE metapackages.
            final_plan=apt_status(info['pve_version'])
            must(not final_plan['blockers'],' '.join(final_plan['blockers']))
            state['planned_targets'].update({k:v['to'] for k,v in final_plan['plan']['changes'].items()})
            checkpoint(state,run)
            if final_plan['plan']['changes']:
                say('正在执行同版本 apt-get dist-upgrade。保持 SSH 或控制台会话。')
                run_apt([*APT_APPLY,'dist-upgrade'],run)
            state['phase']='POSTCHECK'
            checkpoint(state,run)
            updated=packages()
            current=updated[MANAGER]
            must(current['configured'] and version_major(current['version'])==version_major(info['pve_version']),
                 '升级后 PVE 主版本或安装状态异常。')
            post=apt_status(current['version'])
            state['pve_after']=current['version']
            state['versions_after']=post['versions']
            state['tools_still_missing']=needed_tools()
            if not args.no_install_tools:
                must(not state['tools_still_missing'],'更新后有工具缺失  '+' '.join(state['tools_still_missing']))
            state['kernel_images']=[r for name in state['planned_targets']
                                    if (r:=image_release(name.split(':')[0]))]
            state['remaining']=post['upgradable']
            state['phase']='PENDING_PACKAGES' if pending(post) else 'PACKAGES_DONE'
            must(not post['blockers'],' '.join(post['blockers']))
            state['finished']=now_iso()
            checkpoint(state,run)
            return state
        except (Exception,KeyboardInterrupt) as exc:
            state['failed_phase']=state['phase']
            state['phase']='FAILED'
            state['error']=str(exc) if isinstance(exc,Blocked) else type(exc).__name__
            if not args.save_frr:
                checkpoint(state,run)
            say('FRR  '+SAVE_LABELS.get(state.get('frr_save'),'本次保存未确认'))
            say('本次未完成。请检查 '+str(run)+'，不要直接重启。')
            raise

SAVE_LABELS={'SAVED_VERIFIED':'运行配置已写入并核对 /etc/frr/frr.conf',
             'SNAPSHOT_ONLY':'已备份运行副本，未覆盖托管或特殊配置',
             'DISK_ONLY':'服务未运行，仅备份磁盘配置',
             'NOT_INSTALLED':'未发现 FRR','PENDING':'未完成'}
def sanity(args, info, fresh, last, refresh_error=None):
    report=audit(False)
    report['apt']='refreshed' if fresh else 'cached'
    apt=apt_status(report['pve_version'])
    info['pve_version']=report['pve_version']
    frr=frr_status()
    issues=list(apt['blockers'])
    notices=[]
    todo=[]
    tools=inspect_tools(apt,not args.no_install_tools,args.plan and fresh)
    if args.plan:
        issues.extend(tools['problems'])
        if tools['install']:
            todo.append('待补装巡检工具  '+' '.join(tools['install']))
    elif tools['missing']:
        notices.append('本机巡检命令缺失，相关功能受限  '+' '.join(tools['missing']))
    if args.details and args.summary:
        p.error('--details 与 --summary 不能同时使用')
    if args.no_install_tools and tools['missing']:
        notices.append('已关闭自动补装，仍会更新现有软件包。')
    if refresh_error:
        issues.append('刷新 APT 索引失败，本次仅能检查本机状态和缓存。'+refresh_error)
        report['apt']='refresh_failed'
    if pending(apt):
        todo.append('仍有待处理包或被保留的更新。')
    if not fresh and not refresh_error:
        notices.append('使用本机索引。--plan 或 --verify 会刷新索引后再判断。')
    if not info['management']['selected']:
        notices.append('管理地址尚未确认。')
    if info['ipmi'].get('alerts'):
        issues.append('带外管理报告告警，请查看 IPMI 明细。')
    if info.get('hardware',{}).get('storage',{}).get('smart_unconfirmed'):
        issues.append('部分设备未取得 SMART 数据。')
    if info.get('hardware',{}).get('alerts'):
        issues.append('检测到存储告警，请检查 SMART、RAID 或 ZFS 状态。')
    if not info['ipmi']['addresses']:
        notices.append('未取得 BMC IPv4，维护前请另行确认带外控制台。')
    if not apt['versions'].get('proxmox-default-kernel',{}).get('current'):
        notices.append('未发现 proxmox-default-kernel 元包，请核实实际跟踪的内核系列。')
    if frr['mode']=='UNSAFE':
        issues.append('FRR 状态异常或检测到多实例，检查守护进程。')
    if frr.get('startup') in ('disabled','masked','masked-runtime','enabled-runtime'):
        issues.append('FRR 未持久启用，请核对重启后的路由恢复方式。')
    if frr['mode']=='SNAPSHOT_ONLY':
        notices.append('FRR 为特殊配置，运行副本不代表已写入持久化配置。')
    live=sorted(row['vmid'] for row in report['vms'] if row.get('pid',0)>0)
    autostart=onboot_check(live)
    if autostart['without_onboot']:
        notices.append('当前 %d 台活动 VM 未设置 onboot=1，请在维护前核对 HA 或外部调度。'%
                       len(autostart['without_onboot']))
    if autostart['unreadable']:
        notices.append('%d 台活动 VM 未读到本机启动配置。'%len(autostart['unreadable']))
    stale=[row['vmid'] for row in report['vms'] if row['action']=='OK' and row['image']=='DIFFERENT']
    if stale:
        todo.append('另有 %d 台 VM 的 QEMU 已满足本次 CVE 基线，但运行文件不同于当前安装版。'%len(stale))
    services={}
    for unit in ['pve-cluster','pvedaemon','pveproxy']:
        rc,text=command(['systemctl','is-active',unit+'.service'],10)
        services[unit]=text.strip() if text.strip() else 'unknown'
        if rc!=0 or services[unit]!='active':
            issues.append(unit+' 服务未确认正常运行。')
    changes={}
    if last:
        changes['rebooted']=get_boot()!=last['boot_id']
        changes['before']=last.get('pve_before')
        changes['kernel_before']=last['kernel_before']
        changes['kernel_images']=last.get('kernel_images',[])
        changes['last_phase']=last['phase']
        changes['directory']=last['directory']
        changes['time']=last['started']
        changes['frr_save']=last.get('frr_save')
        earlier=last.get('vm_before')
        if earlier is not None:
            changes['vm_before_count']=len(earlier['active'])
            changes['vm_stopped_before_count']=earlier['stopped']
            changes['vm_before_complete']=earlier['complete']
            if not earlier['complete']:
                issues.append('更新前的 VM 清单不完整，不能确认所有 VM 的恢复情况。')
            absent=sorted(set(earlier['active'])-set(live))
            changes['vm_no_longer_active_here']=absent
            if absent:
                issues.append('更新前活动的 %d 台 VM 目前未见在本机运行。请核实迁移、计划停机或未恢复。'%len(absent))
        if last.get('frr_saved_sha256'):
            changes['frr_config_unchanged']=last['frr_saved_sha256']==startup_hash()
            if not changes['frr_config_unchanged']:
                issues.append('FRR 启动配置与维护时保存的版本不同，请核对是否为预期变动。')
        if last['phase'] not in ('PACKAGES_DONE','PENDING_PACKAGES'):
            issues.append('上一次更新记录未正常结束，需核对 last-update.json 和 APT 日志。')
        if changes['kernel_images'] and not any(
                family(rel)==family(os.uname().release) and compare(os.uname().release,'ge',rel)
                for rel in changes['kernel_images']):
            notices.append('上次新装内核与当前运行内核尚未匹配，请确认内核系列和引导目标。')
            if not report['host']['kernel_pending']:
                issues.append('未确认已引导上次安装的内核。')
        was=last.get('frr_before',{})
        if was.get('daemons'):
            changes['bgp_established_before']=was.get('established')
            gone=sorted(set(was['daemons'])-set(frr['daemons']))
            changes['missing_daemons']=gone
            if gone:
                issues.append('更新前可见的 FRR 进程已缺失  '+' '.join(gone))
            if was.get('peer_keys') is not None:
                if frr.get('peer_keys') is None:
                    issues.append('不能复核更新前的 BGP 邻居。')
                else:
                    lost=len(set(was['peer_keys'])-set(frr['peer_keys']))
                    changes['lost_peer_families']=lost
                    if lost:
                        issues.append('更新前 Established 的 BGP 邻居/地址族有 %d 项未恢复，请核对路由。'%lost)
            if changes['frr_save']=='SNAPSHOT_ONLY':
                issues.append('FRR 只保存了运行副本，请核实 SDN 或分文件启动配置。')
        if last.get('planned_targets'):
            installed=installed_packages()
            unresolved=[]
            for ref,target in last['planned_targets'].items():
                hit=lookup(installed,ref)
                if hit is None and ':' not in ref:
                    hit=lookup(installed,ref+':amd64')
                if not hit or (hit['version']!=target and compare(hit['version'],'lt',target)):
                    unresolved.append(ref)
            changes['unconfirmed_packages']=unresolved
            if unresolved:
                issues.append('上次计划中的 %d 个包未确认安装到目标版本，请检查移除或替换情况。'%len(unresolved))
    elif args.verify:
        notices.append('找不到本脚本的升级前记录。本次只检查当前状态，无法对比维护前后的启动及邻居。')
    boot_errors=boot_check(report['host'],changes.get('kernel_images',[]),changes.get('rebooted'),changes.get('kernel_before'))
    issues.extend(boot_errors)
    if report['host']['marker'] or report['host']['kernel_pending']:
        todo.append('宿主机有重启请求或待引导内核。')
    if report['summary']['vm_switch_count']:
        todo.append('%d 台 VM 需切换 QEMU 进程。'%report['summary']['vm_switch_count'])
    if report['summary']['upgrade_packages']:
        todo.append('部分 PVE 安全包版本未达标。')
    code = 2 if issues or report['exit_code']==2 else int(bool(todo or report['exit_code']))
    clean = (not pending(apt) and not apt['blockers'])
    versions=version_table(apt['versions'],last,args.all)
    versions['qemu_running']=dict(collections.Counter(v.get('running_version') or '未知' for v in report['vms']))
    versions['last_tool_install']=(last or {}).get('tool_install',{}).get('install',[])
    return dict(schema_version=2,timestamp=now_iso(),node=info['node'],identity=info,
                versions=versions,tool_check=tools,
                apt=apt,apt_refreshed=fresh,apt_up_to_date=(clean if fresh else None),
                transaction=changes,frr={k:v for k,v in frr.items() if k!='peer_keys'},
                services=services,boot_errors=boot_errors,other_qemu_images=stale,vm_startup=autostart,security=report,
                issues=issues,notes=notices,todo=todo,exit_code=code)

# Shared short output. Keep these helpers identical in the two standalone tools.
def few(values, limit=4):
    values = list(values)
    return ' '.join(map(str,values[:limit])) + (' … 共 %d 项' % len(values) if len(values)>limit else '')

def frr_line(save, same, previous=None, current=None):
    if save == 'SAVED_VERIFIED':
        message = ('上次已保存并核对，文件一致' if same is True else
                   '上次已保存，当前文件变化或缺失' if same is False else '上次已保存，当前文件未核实')
    else:
        message = {'SNAPSHOT_ONLY':'仅保存运行副本，未写入启动配置',
                   'DISK_ONLY':'仅备份磁盘配置，未保存运行配置',
                   'NOT_INSTALLED':'未安装', 'PENDING':'保存尚未确认'}.get(save, '未见保存记录')
    if current is not None:
        message += '  ·  BGP 邻居/地址族 ' + (str(previous)+' → ' if previous is not None else '') + str(current)
    return 'FRR   ' + message

def brief_components(report, startup):
    host, summary = report['host'], report['summary']
    if report.get('packages'):
        pkgs = report['packages']
        parts = []
        for name, title in ((API,'SDN'), (NET,'SDN 配套'), (KVM,'QEMU')):
            data = pkgs[name]
            if name==NET and data['state']=='FIXED' and data['version']==pkgs[API]['version']:
                continue
            part = title + ' ' + (data['version'] or '—')
            if data['state'] != 'FIXED':
                part += ' ' + PKG_TEXT[data['state']]
                if data.get('newer_candidate'):
                    part += '，候选 ' + data['candidate']
            if name==KVM and not report.get('disk_verified'):
                part += '，文件未核实'
            parts.append(part)
        print('补丁  ' + '  ·  '.join(parts))
    pending = host['kernel_pending']
    kernel = host['kernel_running']
    line = '主机  ' + kernel + (' → '+pending+' 待引导' if pending else '')
    if host['marker']:
        line += '  ·  请求重启 ' + (few(host['listed_packages'],3) or '（未登记包名）')
    elif not pending:
        line += '  ·  ' + ('引导状态待核实' if host['review'] else '未见重启请求')
    if host['pins']:
        line += '  ·  固定 ' + (host['pins'].get('next') or host['pins'].get('persistent','?'))
    print(line)
    if 'vms' not in report:
        return
    vm = ['运行版达标 %d/%d'%(len(summary['ok_vmids']),len(report['vms']))] if report['vms'] else ['无活动 VM']
    for key, label in (('restart_vmids','待切换'),('upgrade_first_vmids','先升级再切换'),('review_vmids','待核实')):
        if summary[key]:
            vm.append('%s %d 台'%(label,len(summary[key])))
    vm.append('已停 %d'%report['stopped_count'])
    print('VM    ' + '  ·  '.join(vm))
    if startup and (host['marker'] or pending or summary['vm_switch_count']):
        warnings = []
        for key, label in (('without_onboot','未设 onboot=1'),('unreadable','自启配置未知')):
            if startup[key]:
                warnings.append('%d 台%s'%(len(startup[key]),label))
        if warnings:
            print('恢复  ' + '，'.join(warnings) + '，重启前核对 HA 或保存开机名单。')

def boot_check(host, images=(), rebooted=False, kernel_before=None):
    running, target = host['kernel_running'], host['kernel_pending']
    pin = host['pins'].get('next') or host['pins'].get('persistent')
    errors = []
    if pin and pin != (target or running):
        errors.append('固定内核与预期启动版本不同，检查引导项。')
    if any('proxmox-boot-pin' in note or 'next-boot-pin' in note for note in host.get('notes',[])):
        errors.append('内核固定项无法确认，请检查引导配置。')
    if host['other_series'] and not pin:
        errors.append('另有较新内核系列，核对默认引导目标 '+few(host['other_series'],2))
    if target and target.endswith('-pve'):
        for prefix in ('vmlinuz-', 'initrd.img-'):
            path = BOOT/(prefix+target)
            try:
                if not path.is_file() or path.stat().st_size==0:
                    errors.append('请核对缺失或空的引导文件 '+str(path))
            except OSError:
                errors.append('无法核对引导文件 '+str(path))
    if images and not any(family(x)==family(running) and compare(target or running,'ge',x) for x in images):
        errors.append('上次安装的内核与当前内核系列或目标不符。')
    if rebooted and target and (target in images or running==kernel_before):
        errors.append('更新后已重启，目标内核仍未生效，请先检查引导项。')
    return errors
# End of shared short output.

def node_brief(res, args):
    info, report = res['identity'], res['security']
    apt, last, frr, tools = res['apt'], res['transaction'], res['frr'], res['tool_check']
    host, s = report['host'], report['summary']
    reboot = host['marker'] or bool(host['kernel_pending'])
    reasons = list(dict.fromkeys(res['issues']+host['review']+report['issues']))
    plan = apt['plan']
    complete = res['apt_up_to_date']
    after = last.get('rebooted')
    if s['upgrade_packages'] or last.get('unconfirmed_packages'):
        title = '补丁或计划包未达标，先核实安装'
    elif pending(apt) or (args.plan and tools['install']):
        title = '还有软件包待处理'
    elif complete is not True:
        title = '暂不能确认更新已装完' if reasons else '仅查缓存，使用 --verify 核实'
    elif last.get('last_phase') not in (None,'PACKAGES_DONE','PENDING_PACKAGES'):
        title = '上次更新未正常完成，请核实'
    elif last.get('vm_no_longer_active_here'):
        title = '更新已安装，需核对 VM 恢复情况'
    elif host['review'] or res.get('boot_errors'):
        title = '更新已安装，需核实重启或引导项'
    elif s['review_vmids'] or report['issues']:
        title = '更新已安装，补丁生效情况待核实'
    elif reboot:
        title = '更新已装完，待重启宿主机' + ('并恢复 VM' if report['vms'] else '')
    elif s['vm_switch_count']:
        title = '更新已装完，待切换 VM 的 QEMU 进程'
    elif res['other_qemu_images']:
        title = '所查补丁已达标，部分 VM 运行版与磁盘不同'
    else:
        title = '更新已装完，未见重启待办'
    if res['exit_code']==2 and '核实' not in title:
        title += '，另有异常'
    print('%s  |  %s  [exit %d]'%(res['node'],title,res['exit_code']))
    mgmt = info['management']['selected'] or {}
    bmc = info['ipmi']
    ips = [x['ip'] for x in bmc['addresses']]
    print('节点  PVE %s  ·  管理 %s  ·  IPMI %s'%(report['pve_version'],mgmt.get('ip','未确认'),few(ips,2) or '未取得'))
    parts = [('APT 已刷新' if res['apt_refreshed'] else 'APT 缓存'),
             '待升级 %d'%plan['upgrades'],'待新装 %d'%plan['new']]
    if plan['removals'] or plan['kept']:
        parts.append('移除 %d  保留 %d'%(plan['removals'],plan['kept']))
    parts.append('dpkg 正常' if apt['dpkg_clean'] else 'dpkg 异常')
    if after is not None:
        parts.append('已跨越重启' if after else '更新后未重启')
    print('更新  '+'  ·  '.join(parts))
    pending_names = sorted(set(apt['upgradable']) | set(plan['changes']) | set(last.get('unconfirmed_packages',[])))
    if pending_names:
        print('待办  '+few(pending_names))
    if plan['remove_names']:
        print('移除预演  '+few(plan['remove_names']))
    if args.plan and tools['install']:
        print('待补装  '+few(tools['install']))
    if tools['missing'] and not (args.plan and tools['install']):
        print('缺少工具  '+few(tools['missing']))
    brief_components(report,res['vm_startup'])
    if last.get('vm_no_longer_active_here'):
        print('本机未见  '+few(last['vm_no_longer_active_here']))
    if res['other_qemu_images']:
        print('提示  %d 台达标但运行文件不同于磁盘。'%len(res['other_qemu_images']))
    if frr.get('mode')!='ABSENT' or last.get('frr_save') not in (None,'NOT_INSTALLED'):
        print(frr_line(last.get('frr_save'),last.get('frr_config_unchanged'),
                       last.get('bgp_established_before'),frr.get('established')))
    if args.summary:
        print('范围  快速模式未查硬件和详细传感器。')
    alerts = list(bmc.get('alerts',[])) + list(info.get('hardware',{}).get('alerts',[]))
    sel = bmc.get('sel') or {}
    if str(sel.get('Percent Used','')).strip()=='100%':
        alerts.append('SEL 已用 100%')
    if str(sel.get('Overflow','')).lower() in ('true','yes','1'):
        alerts.append('SEL 日志溢出')
    if alerts:
        print('告警  '+'  /  '.join(alerts[:3])+('  另有 %d 项'% (len(alerts)-3) if len(alerts)>3 else ''))
    for prefix, source in [('带外管理报告告警',bmc.get('alerts')), ('检测到存储告警',info.get('hardware',{}).get('alerts'))]:
        if source:
            reasons = [m for m in reasons if not m.startswith(prefix)]
    if not ips:
        reasons.append('维护前确认带外控制台可用。')
    if frr.get('mode') in ('SNAPSHOT_ONLY','INACTIVE') and last.get('frr_save')!='SAVED_VERIFIED':
        reasons.append('FRR 运行配置未确认写入启动文件。')
    if last.get('lost_peer_families'):
        print('BGP   未恢复的邻居或地址族 %d 项'%last['lost_peer_families'])
    if host['other_series']:
        print('其他系列  '+few(host['other_series'],2))
    for msg in reasons[:3]:
        print('核实  '+msg)
    if len(reasons)>3:
        print('另有 %d 项待核实，加 --details 展开。'%(len(reasons)-3))

def print_status(res,args):
    if not (args.all or args.cves or args.details):
        return node_brief(res,args)
    print_net(res['identity'])
    apt, last, frr, report = (res[k] for k in ['apt','transaction','frr','security'])
    plan=apt['plan']
    verdict=['所查项目已完成' if res['apt_refreshed'] else '按缓存未见待处理项',
             '仍有待生效或待更新项目','检查未完成或存在异常']
    heading('PVE 更新与运行状态')
    print('总览  %s  [exit %d]'%(verdict[res['exit_code']],res['exit_code']))
    print('APT  %s  ·  待升级 %d  ·  新增 %d  ·  删除 %d  ·  保留 %d  ·  dpkg %s'%
          ('已刷新' if res['apt_refreshed'] else '缓存',plan['upgrades'],plan['new'],
           plan['removals'],plan['kept'],'正常' if apt['dpkg_clean'] else '异常'))
    if apt['holds']:
        print('  已锁定  '+' '.join(apt['holds']))
    tools=res['tool_check']
    if tools['missing']:
        print('  缺少工具  '+' '.join(tools['missing']))
    if tools['plan']:
        print('  补装工具及其依赖的独立模拟计划')
        for name,item in tools['plan']['changes'].items():
            print('    %-32s %s → %s'%(name,item['from'] or '新装',item['to']))
    if res['versions']['last_tool_install']:
        print('  上次计划补装工具  '+' '.join(res['versions']['last_tool_install']))
    if plan['remove_names']:
        print('  计划移除  '+' '.join(plan['remove_names']))
    if args.plan or args.all:
        if plan['changes']:
            print('  本次可更新或新增的包')
            for name,item in plan['changes'].items():
                print('    %-32s %s → %s'%(name,item['from'] or '新装',item['to']))
    if apt['upgradable']:
        print('  仍可升级  '+' '.join(apt['upgradable'][:16])+
              (' … 共 %d 个'%len(apt['upgradable']) if len(apt['upgradable'])>16 else ''))
    if last:
        print('上次更新  %s  ·  %s  ·  %s'%(last['time'],last['last_phase'],
              '已跨越重启' if last['rebooted'] else '更新后尚未整机重启'))
        print('  PVE  %s → %s  ·  内核  %s → %s'%(last['before'],report['pve_version'],
               last['kernel_before'],report['host']['kernel_running']))
        print('  备份与记录  '+last['directory'])
        print('  FRR 保存  '+SAVE_LABELS.get(last['frr_save'],'未知'))
        if 'frr_config_unchanged' in last:
            print('  FRR 文件  '+('与保存时一致' if last['frr_config_unchanged'] else '已变化或缺失'))
        if last.get('unconfirmed_packages'):
            print('  上次未确认的包  '+' '.join(last['unconfirmed_packages']))
        if 'vm_before_count' in last:
            print('  更新前活动 VM %d  ·  当时已停止 %d  ·  原活动列表中当前未见在本机运行 %d'%
                  (last['vm_before_count'],last['vm_stopped_before_count'],len(last['vm_no_longer_active_here'])))
            id_lines('需核对去向的 VMID',last['vm_no_longer_active_here'])
    print('FRR  %s  ·  %s'%(frr['mode'],' '.join(frr['daemons']) or frr['service']))
    if frr['missing']:
        print('  缺少守护进程  '+' '.join(frr['missing']))
    if frr['established'] is not None:
        previous=last.get('bgp_established_before')
        print('  BGP Established 邻居/地址族  '+(str(previous)+' → ' if previous is not None else '')+str(frr['established']))
    for note in frr['notes']:
        print('  '+note)
    print('管理服务  '+'  '.join(n+'='+state for n,state in res['services'].items()))
    for group,label in [('issues','需核实'),('todo','待处理'),('notes','提示')]:
        for msg in res[group]:
            print('  '+label+'  '+msg)
    if not args.summary:
        show_versions(res['versions'])
    running=res['versions']['qemu_running']
    if running:
        print('  QEMU 实际运行版  '+'  ·  '.join('%s × %d 台'%(ver,n) for ver,n in sorted(running.items())))
    if res['other_qemu_images'] and args.all:
        id_lines('达标但 QEMU 进程与磁盘文件不同',res['other_qemu_images'])
    if args.all or args.plan:
        id_lines('活动 VM 未设置 onboot=1',res['vm_startup']['without_onboot'])
        id_lines('未读取到启动配置',res['vm_startup']['unreadable'])
    if args.all or args.cves:
        display(report,args.all,args.cves,not args.all)
    else:
        h=report['host']
        print('\n宿主机  '+HOST_TEXT[h['status']]+'  ·  运行 '+h['kernel_running']+
              '  ·  同系列待引导 '+(h['kernel_pending'] or '未见'))
        if h['listed_packages']:
            print('  重启登记  '+' '.join(h['listed_packages']))
        if h['pins']:
            print('  固定启动项  '+str(h['pins']))
        if h['other_series']:
            print('  其他较新系列  '+' '.join(h['other_series'])+'  请核对默认启动项。')
        ids=report['summary']['host_update_cves']
        if ids:
            print('  关联公告或更新日志提及  '+' '.join(ids[:6])+'  （--cves 查看详情）')
        for issue in h['review']+report['issues']:
            print('  需核实  '+issue)
        print('安全包  已安装 / 候选')
        for name,p in report['packages'].items():
            print('  %-23s %-15s / %-15s %s'%(name,p['version'] or '-',p['candidate'] or '-',PKG_TEXT[p['state']]))
        c=report['summary']
        print('VM  在查 %d  ·  已停止 %d  ·  补丁达标 %d  ·  待切换 %d  ·  先升级 %d  ·  待核实 %d'%(
              len(report['vms']),report['stopped_count'],len(c['ok_vmids']),len(c['restart_vmids']),
              len(c['upgrade_first_vmids']),len(c['review_vmids'])))
        print('  --all 查看 VMID、运行版本及 vhost-net，--cves 查看宿主机升级记录。')
    if res['exit_code']!=0:
        print('脚本不自动重启。处理待办或完成维护后，执行 bash '+APP+' --verify 复核。')

def main():
    p=argparse.ArgumentParser(prog='bash '+APP,allow_abbrev=False,
        description='Linux 独立服务器硬件与 IPMI 只读巡检。PVE 8/9 支持同代更新和复核，默认只检查，不自动重启。',
        epilog='退出码 0 检查通过，1 有更新/待生效，2 需核实，3 操作失败或安全检查阻止升级。')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--versions',action='store_true',help='只读显示系统和 PVE 组件的安装版本、上次更新前版本和 APT 缓存候选')
    p.add_argument('--no-install-tools',action='store_true',help='配合 --plan 或 --update，关闭自动补装巡检工具')
    mode.add_argument('--inventory','--standalone',dest='inventory',action='store_true',help='只读采集硬件、网卡与 IPMI，不需要 PVE')
    mode.add_argument('--ipmi',action='store_true',help='只读本地 BMC、传感器和近期事件，不需要 PVE')
    p.add_argument('--smart',action='store_true',help='用 smartctl 读取磁盘状态，适用于 --inventory 或 PVE 检查、计划、升级后和复核')
    p.add_argument('--redact',action='store_true',help='在 --inventory 或 --ipmi 中隐藏主机名、地址、序列号和事件正文')
    mode.add_argument('--check',action='store_true',help='默认，按本地缓存检查')
    mode.add_argument('--plan','--refresh',dest='plan',action='store_true',help='刷新 APT 索引并模拟升级')
    mode.add_argument('--update',action='store_true',help='先保存 FRR，补齐巡检工具，按现有源执行同代 dist-upgrade 并复查')
    mode.add_argument('--verify',action='store_true',help='刷新索引，核实当前版本、内核、VM、FRR 及上次更新')
    mode.add_argument('--save-frr',action='store_true',help='只备份及保存 FRR，不运行 APT')
    p.add_argument('--setup-ipmi',action='store_true',help='与 --update 使用，额外尝试加载本机 IPMI 模块')
    p.add_argument('--mgmt-ip',help='指定一个本机管理 IP，必须绑定在本机')
    p.add_argument('--ipmi-channel',type=int,choices=range(12),help='指定本地 IPMI LAN 通道')
    p.add_argument('--all',action='store_true',help='展开 DIMM、全部 SDR 读数，PVE 模式另含包清单和逐台 VM')
    p.add_argument('--cves',action='store_true',help='展开版本区间与相关 CVE')
    p.add_argument('--details',action='store_true',help='展开原有硬件、IPMI、软件包和维护详情。默认只输出关键结果和异常')
    p.add_argument('--summary',action='store_true',help='PVE 快速汇总，跳过硬件详情和慢速 BMC 查询')
    p.add_argument('--json',action='store_true',help='输出 JSON 到标准输出，进度信息走标准错误')
    args=p.parse_args()
    if args.details and args.summary:
        p.error('--details 与 --summary 不能同时使用')
    if args.no_install_tools and not (args.plan or args.update):
        p.error('--no-install-tools 仅用于 --plan 或 --update')
    if args.smart and (args.summary or args.ipmi or args.versions or args.save_frr):
        p.error('--smart 仅用于 --inventory、--check、--plan、--update 或 --verify')
    if args.versions and (args.mgmt_ip or args.ipmi_channel is not None or args.cves or args.summary):
        p.error('--versions 支持 --all 和 --json')
    if args.redact and not (args.inventory or args.ipmi):
        p.error('--redact 仅用于 --inventory 或 --ipmi')
    if args.ipmi and args.mgmt_ip:
        p.error('--ipmi 模式不采集管理网地址，请改用 --inventory')
    if (args.inventory or args.ipmi) and (args.summary or args.cves):
        p.error('--summary 和 --cves 仅用于 PVE 维护模式')
    if args.setup_ipmi and not args.update:
        p.error('--setup-ipmi 只用于 --update')
    os.umask(0o077)
    info=None
    try:
        if args.versions:
            return versions_only(args)
        if args.inventory or args.ipmi:
            return inventory_report(args)
        must(os.geteuid()==0,'请在目标 PVE 服务器上用 root 运行。')
        snap=packages()
        must(snap[MANAGER]['configured'],'未确认 pve-manager 已配置。普通 Linux 服务器可使用 --inventory 或 --ipmi。')
        must((PVE/'local').is_dir(),'未确认 pmxcfs 的 /etc/pve/local，停止操作。')
        info=net_inventory(args,snap,quick=args.update)
        fresh=args.update or args.plan or args.verify
        refresh_error=None
        if not args.json and (args.update or args.save_frr) and (args.all or args.cves or args.details):
            if args.update:
                print('升级前')
            print_net(info)
        if args.update or args.save_frr:
            state=update_transaction(args,info)
            if args.save_frr:
                status=state['frr_save']
                rc=0 if status=='SAVED_VERIFIED' else 1 if status=='NOT_INSTALLED' else 2
                if args.json:
                    print(json.dumps(dict(identity=info,result=status,directory=state['directory'],exit_code=rc),
                                     ensure_ascii=False))
                else:
                    print('FRR  '+SAVE_LABELS[status]+'  ·  '+state['directory'])
                return rc
            info=net_inventory(args,packages())
            if not args.json:
                print('升级后复查', flush=True)
        elif fresh:
            try:
                refresh_apt()
            except Blocked as exc:
                fresh=False
                refresh_error=str(exc)
        res=sanity(args,info,fresh,prior(),refresh_error)
        if args.json:
            print(json.dumps(res,ensure_ascii=False,indent=2))
        else:
            print_status(res,args)
        return res['exit_code']
    except (Blocked,ValueError,TypeError,KeyError,OSError,RuntimeError,tarfile.TarError,KeyboardInterrupt) as exc:
        reason=str(exc) if isinstance(exc,(Blocked,ValueError,OSError)) else type(exc).__name__
        if args.json:
            print(json.dumps(dict(identity=info,exit_code=3,error=reason),ensure_ascii=False))
        else:
            say('未完成  '+reason)
        return 3

if __name__ == '__main__':
    sys.exit(main())
PVE_AUDIT_PY
