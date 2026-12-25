#!/bin/sh
# PVE 8/9 QEMU maintenance, one node and one open maintenance record at a time.
# bash pve-vm-power.sh save
# bash pve-vm-power.sh shutdown -j 8 --apply
# bash pve-vm-power.sh restore  -j 4 --apply
# bash pve-vm-power.sh status
# bash pve-vm-power.sh archive --apply
# Optional: shutdown --fast --apply (16 workers, 20s graceful period per VM).
# --fast or --force-after N authorizes qm stop after revalidation. DATA LOSS RISK.
# Normal shutdown never requests a hard stop. --timeout alone stays graceful.
# State files are local to this host. Never start all stopped VMs on a missing record.
# Documentation: https://pve.proxmox.com/pve-docs/qm.1.html
# https://github.com/proxmox/pve-docs/blob/master/qm.adoc
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
exec /usr/bin/python3 -I -B -X utf8 - "$@" <<'PVE_VM_POWER'
import argparse
import collections
import concurrent.futures as futures
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

ROOT = Path('/var/lib/pve-vm-power')
PVE = Path('/etc/pve')
PROC = Path('/proc')
PIDDIR = Path('/run/qemu-server')
MACHINE = Path('/etc/machine-id')
BOOT = Path('/proc/sys/kernel/random/boot_id')
CLI = 'bash pve-vm-power.sh'
ENV = dict(os.environ, LC_ALL='C', LANG='C', LANGUAGE='C', TERM='dumb',
           PATH='/usr/sbin:/usr/bin:/sbin:/bin', SYSTEMD_PAGER='cat')
for key in ('PERL5LIB','PERL5OPT','PYTHONPATH','BASH_ENV','ENV','CDPATH'):
    ENV.pop(key,None)
HALT = threading.Event()
WRITE_LOCK = threading.Lock()
NAMERE = re.compile(r'[0-9]{8}-[0-9]{6}-[a-f0-9]{10}')
VMRE = re.compile(r'[1-9][0-9]{2,8}')
STATES = ('running','stopped','paused','suspended','unknown')
NAMES = {'running':'运行','stopped':'关机','paused':'暂停','suspended':'挂起','unknown':'状态待核实'}
ORDER_LAST = 2**62

class Problem(Exception):
    pass

class CommandTimeout(Problem):
    pass

def ensure(test,msg):
    if not test:
        raise Problem(msg)

def clean(s,limit=170):
    return ' '.join(''.join(c for c in str(s) if c.isprintable()).split())[:limit]

def now():
    return dt.datetime.now().astimezone().isoformat(timespec='seconds')

def sha(s):
    return hashlib.sha256(s.encode('utf8')).hexdigest()

def serialize(obj):
    return (json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf8')

def note(s):
    print(s,file=sys.stderr,flush=True)

def run_cmd(argv,timeout):
    # Direct child processes only. No shell and no interpolation of VM names.
    # A CLI timeout does not imply the PVE worker has stopped.
    try:
        p=subprocess.run(argv,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,text=True,encoding='utf-8',errors='replace',
                         timeout=timeout,check=False,start_new_session=True,umask=0o022)
        return p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired:
        raise CommandTimeout(argv[0]+' 超时，PVE 后台任务可能仍在运行，请查任务记录')
    except OSError as e:
        raise Problem('不能执行 '+argv[0]+' ('+str(e.errno)+')')

def api(path,*args,timeout=90):
    rc,out,err=run_cmd(['pvesh','get',path,*args,'--output-format','json'],timeout)
    ensure(not rc,'读取 PVE API 失败 '+path+'  '+clean(err))
    try:
        return json.loads(out)
    except ValueError:
        raise Problem('PVE API 未返回有效 JSON  '+path)

def node_info():
    ensure(os.geteuid()==0,'请在 PVE 宿主机以 root 执行。')
    try:
        actual=(PVE/'local').resolve(strict=True)
        ensure(actual.parent==(PVE/'nodes').resolve(strict=True) and (actual/'qemu-server').is_dir(),
               '无法确认本节点的 pmxcfs 路径。')
        node=actual.name
        ensure(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]*',node)
               and node.split('.')[0].lower()==socket.gethostname().split('.')[0].lower(),
               'PVE 节点名与本机主机名不一致，停止操作。')
        machine=MACHINE.read_text().strip()
        boot=BOOT.read_text().strip()
        ensure(re.fullmatch(r'[a-fA-F0-9]{32}',machine) and boot,'无法确认宿主机身份或启动标识。')
        return dict(node=node,machine=sha(machine),boot=boot)
    except OSError:
        raise Problem('未找到可读取的 PVE 本机配置或机器标识，请检查 pve-cluster 和 /etc/pve/local。')

def validate_vmid(v):
    ensure(VMRE.fullmatch(str(v)),'发现无效 VMID，放弃本次查询。')
    return int(v)

def parse_ranges(s):
    result=[]
    if s is None:
        return result
    for x in s.split(','):
        ends=x.strip().split('-')
        ensure(1<=len(ends)<=2,'VMID 格式应为 100,105,110-120。')
        a,b=validate_vmid(ends[0]),validate_vmid(ends[-1])
        ensure(a<=b,'VMID 范围不能倒置。')
        result.append((a,b))
    return result

def in_ranges(num,ranges):
    return any(a<=num<=b for a,b in ranges)

def has_flag(x):
    return str(x).strip().lower() in ('1','yes','true','on')

def ha_ids():
    # Include resources even when their requested state is ignored or disabled.
    try:
        data=(PVE/'ha/resources.cfg').read_text()
    except FileNotFoundError:
        ensure((PVE/'local/qemu-server').is_dir(),'pmxcfs 已不可用。')
        return set()
    result=set()
    for line in data.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        m=re.fullmatch(r'\s*(vm|ct)\s*:\s*(\d+)\s*(?:#.*)?',line)
        if m:
            if m[1]=='vm':
                result.add(validate_vmid(m[2]))
        elif not line[:1].isspace() or re.match(r'^\s*vm\s*:',line):
            raise Problem('无法解析 HA 资源文件，未确认托管状态。')
    return result

def startup_values(text):
    vals={}
    for token in text.split(',') if text else []:
        key,sep,value=token.strip().partition('=')
        if not sep:
            key,value='order',key
        ensure(key in ('order','up','down') and re.fullmatch(r'[0-9]+',value)
               and len(value)<=12 and key not in vals,'无法解析 startup 顺序或延时。')
        vals[key]=int(value)
    return vals.get('order'),vals.get('up',0),vals.get('down',0)

def config_for(vmid,managed):
    path=PVE/'local/qemu-server'/(str(vmid)+'.conf')
    try:
        raw=path.read_text(encoding='utf-8',errors='replace')
    except FileNotFoundError:
        raise Problem('配置已不在本机，可能已迁移或删除')
    active={}
    for line in raw.splitlines():
        if line.strip().startswith('['):  # exclude snapshots and pending changes
            break
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key,sep,value=line.partition(':')
        ensure(sep and key.strip() not in active,'VM 配置为空或有重复字段，请复核')
        active[key.strip()]=value.strip()
    ensure(active,'空白 VM 配置，请复核')
    order,up,down=startup_values(active.get('startup',''))
    # Store a one-way identifier, never a raw guest configuration or password.
    identity=[]
    for k,patt in [('smbios1',r'(?:^|,)uuid=([^,]+)'),('meta',r'(?:^|,)ctime=(\d+)'),
                   ('vmgenid',r'^([a-fA-F0-9-]{32,36})$')]:
        match=re.search(patt,active.get(k,''))
        if match:
            identity.append(k+'='+match[1].lower())
    if not any(x.startswith(('smbios1=','vmgenid=')) for x in identity):
        identity=[k+'='+v for k,v in sorted(active.items()) if k not in ('lock','onboot','startup','digest')]
    ensure(identity,'不能确认 VM 身份')
    return dict(vmid=vmid,name=clean(active.get('name','VM '+str(vmid)),100),
        fingerprint=sha('\n'.join(identity)),order=order,up=up,down=down,
        ha=vmid in managed,template=has_flag(active.get('template')),onboot=has_flag(active.get('onboot')),
        lock=clean(active.get('lock',''),48),saved_ram=bool(active.get('vmstate')))

def power_state(row):
    raw=str(row.get('status','')).lower()
    qmp=str(row.get('qmpstatus') or '').lower()
    if raw in ('paused','suspended') or qmp in ('paused','suspended'):
        return 'suspended' if 'suspended' in (raw,qmp) else 'paused'
    if raw=='stopped' and qmp in ('','stopped') and row.get('pid') in (None,0,'0',''):
        return 'stopped'
    if raw=='running' and qmp in ('','running'):
        return 'running'
    return 'unknown'

def instance_key(vid,reported_pid):
    # PVE local PID + /proc/PID/stat start ticks, not just a reusable VMID.
    # Do not save raw process arguments, which can contain sensitive material.
    try:
        pidfile=PIDDIR/(str(vid)+'.pid')
        pid=int(pidfile.read_text().strip())
        if pid<2 or (reported_pid and int(reported_pid)!=pid):
            return None
        proc=PROC/str(pid)
        ticks=int((proc/'stat').read_bytes().rsplit(b')',1)[1].split()[19])
        args=(proc/'cmdline').read_bytes().split(b'\0')
        if not any(x==b'-id' and y==str(vid).encode() for x,y in zip(args,args[1:])):
            return None
        if int(pidfile.read_text().strip())!=pid:
            return None
        return '%d/%d'%(pid,ticks)
    except (OSError,ValueError,IndexError,TypeError):
        return None

def combine(cfg,info):
    r=dict(cfg)
    r['state']=power_state(info)
    if r['saved_ram'] or r['lock']=='suspended':
        r['state']='suspended'
    r['lock']=r['lock'] or clean(info.get('lock') or '',48)
    r['template']=r['template'] or has_flag(info.get('template'))
    ha=info.get('ha')
    r['ha']=r['ha'] or (isinstance(ha,dict) and has_flag(ha.get('managed')))
    r['instance']=instance_key(r['vmid'],info.get('pid')) if r['state']=='running' else None
    return r

def single(node,vid):
    info=api('/nodes/%s/qemu/%d/status/current'%(node,vid),timeout=40)
    ensure(isinstance(info,dict) and str(info.get('vmid',vid))==str(vid),'单机状态返回不匹配')
    # Recheck placement, HA and locks as close as possible to issuing qm.
    return combine(config_for(vid,ha_ids()),info)

def inventory(node):
    rows=api('/nodes/'+node+'/qemu','--full','1',timeout=180)
    ensure(isinstance(rows,list),'未取得本节点的 QEMU 清单。')
    managed=ha_ids()
    out={}
    for item in rows:
        ensure(isinstance(item,dict),'PVE 返回了无效的 VM 记录。')
        vid=validate_vmid(item.get('vmid'))
        ensure(vid not in out,'本机清单出现重复 VMID。')
        out[vid]=combine(config_for(vid,managed),item)
    disk={validate_vmid(p.stem) for p in (PVE/'local/qemu-server').iterdir() if p.name.endswith('.conf')}
    ensure(disk==set(out),'PVE API 与本机配置清单不一致，可能正有迁移或创建任务。请稍后重试。')
    ensure(managed==ha_ids(),'读取期间 HA 资源发生变化，请重试。')
    return out

def restricted(vm):
    if vm['template']:
        return '模板'
    if vm['ha']:
        return 'HA 托管'
    if vm['lock']:
        return '锁定 '+vm['lock']
    if vm['state'] not in ('running','stopped'):
        return NAMES.get(vm['state'],'未知')
    return ''

def draft(host,live,args):
    only,exclude=parse_ranges(args.only),parse_ranges(args.exclude)
    for left,right in only+exclude:
        ensure(any(left<=x<=right for x in live),'筛选条件未匹配任何本机 VM  '+str(left)+'-'+str(right))
    items=[]
    for vid,v in sorted(live.items()):
        selected=(not only or in_ranges(vid,only)) and not in_ranges(vid,exclude)
        items.append(dict(v,selected=selected))
    ensure(any(x['selected'] for x in items) or not live,'筛选后没有本机 VM。')
    return dict(format=1,host=host,created=now(),only=args.only,exclude=args.exclude,
                vms=items)

def directory_sync(folder):
    fd=os.open(folder,os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def write_data(path,data,exclusive=False):
    temp=path.parent/('.'+path.name+'-'+secrets.token_hex(6))
    try:
        with temp.open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exclusive:
            os.link(temp,path)
            temp.unlink()
        else:
            os.replace(temp,path)
        directory_sync(path.parent)
    finally:
        temp.unlink(missing_ok=True)

def private(path,folder=False):
    st=path.lstat()
    ensure((stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode))
           and st.st_uid==0 and not st.st_mode & 0o077,'状态路径不是 root 私有文件或目录  '+str(path))
    if not folder:
        ensure(st.st_size<64*1024*1024,'记录过大，拒绝读取。')

def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False

@contextlib.contextmanager
def lock_record(write):
    if not exists(ROOT):
        if not write:
            yield
            return
        ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
        directory_sync(ROOT.parent)
    private(ROOT,True)
    fd=os.open(ROOT,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd,(fcntl.LOCK_EX if write else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem('本节点还有一个批次在运行，请等待结束。')
        yield
    finally:
        os.close(fd)

def event(run,**fields):
    path=run/'events.jsonl'
    payload=(json.dumps(dict(time=now(),**fields),ensure_ascii=False)+'\n').encode('utf-8')
    with WRITE_LOCK:
        if exists(path):
            private(path)
        with path.open('ab') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(payload); f.flush(); os.fsync(f.fileno())

def save_record(rec):
    ensure(rec['vms'],'节点没有可记录的 VM。')
    rid=dt.datetime.now().strftime('%Y%m%d-%H%M%S-')+secrets.token_hex(5)
    run=ROOT/rid
    run.mkdir(mode=0o700)
    data=serialize(rec)
    write_data(run/'state.json',data,True)
    for state in ('running','stopped'):
        ids=''.join(str(v['vmid'])+'\n' for v in rec['vms'] if v['state']==state and not v['template'])
        write_data(run/(state+'.txt'),ids.encode(),True)
    event(run,action='save',total=len(rec['vms']))
    write_data(run/'phase',b'saved\n')
    directory_sync(run)
    directory_sync(ROOT)
    pointer=dict(id=rid,digest=hashlib.sha256(data).hexdigest())
    write_data(ROOT/'active.json',serialize(pointer),True)
    return run

def current(host):
    path=ROOT/'active.json'
    if not exists(path):
        return None,None,None
    private(path)
    link=json.loads(path.read_bytes())
    ensure(isinstance(link,dict) and NAMERE.fullmatch(str(link.get('id',''))),'活动记录指针无效。')
    run=ROOT/link['id']
    private(run,True)
    private(run/'state.json')
    private(run/'phase')
    data=(run/'state.json').read_bytes()
    ensure(hashlib.sha256(data).hexdigest()==link.get('digest'),'原始状态文件校验失败，请检查备份。')
    rec=json.loads(data)
    ensure(isinstance(rec,dict) and rec.get('format')==1 and rec.get('vms'),'状态文件不完整。')
    ensure(all(rec['host'][k]==host[k] for k in ('node','machine')),'记录属于其他宿主机，禁止跨节点使用。')
    seen=set()
    for row in rec['vms']:
        k=validate_vmid(row['vmid'])
        ensure(k not in seen and row['state'] in STATES and type(row['selected']) is bool,'原始状态记录不合法。')
        seen.add(k)
    phase=(run/'phase').read_text().strip()
    ensure(phase in ('saved','shutdown','restore'),'维护阶段无效。')
    return run,rec,phase

def decision(old,cur,mode):
    if not old['selected']:
        return 'excluded','不在本批范围'
    if old['template']:
        return 'template','原记录为模板'
    if cur is None:
        return 'review','已不在本机，核对迁移或删除'
    if old['fingerprint']!=cur['fingerprint']:
        return 'review','VM 身份信息已改变，核对是否复用了 VMID'
    if old['state']=='stopped':
        if cur['state']=='stopped':
            return 'off','原本关机，保持关机'
        return 'changed','原本关机，当前'+NAMES[cur['state']]+'，不自动处理'
    if old['state']!='running':
        return 'review','原状态为'+NAMES[old['state']]+'，需人工核实'
    if old['ha'] or cur['ha']:
        return 'review','HA 托管，需在 HA 中核实'
    if cur['template']:
        return 'review','当前为模板'
    reason=restricted(cur)
    if reason:
        return 'review','当前'+reason
    goal='stopped' if mode=='shutdown' else 'running'
    if cur['state']==goal:
        return 'done','已经'+NAMES[goal]
    if mode=='shutdown' and old['lock']:
        return 'review','记录时存在锁 '+old['lock']+'，本批不执行关机'
    if old['lock']:
        return 'review','记录时存在锁 '+old['lock']+'，本批不自动启动'
    return 'todo','需正常关机' if mode=='shutdown' else '需恢复开机'

def groupkey(vm):
    return vm['order'] if vm['order'] is not None else ORDER_LAST

def build_plan(rec,live,mode):
    buckets=collections.defaultdict(list)
    details=[]
    for old in rec['vms']:
        vid=old['vmid']
        cur=live.get(vid)
        kind,reason=decision(old,cur,mode)
        buckets[kind].append(vid)
        details.append(dict(vmid=vid,name=old['name'],original=old['state'],
                            current=cur['state'] if cur else 'missing',kind=kind,reason=reason))
    oldids={v['vmid'] for v in rec['vms']}
    extra=sorted(set(live)-oldids)
    for key in ('done','todo','changed','review','off','excluded','template'):
        buckets.setdefault(key,[])
    return dict(groups=dict(buckets),details=details,added=extra,
                active_local=sorted(k for k,v in live.items() if not v['template'] and v['state']!='stopped'),
                autostart_off=sorted(v['vmid'] for v in rec['vms'] if v['state']=='stopped' and not v['template']
                                     and v['vmid'] in live and live[v['vmid']]['onboot']))

def item_timeout(vm,args):
    if args.force_after is not None:
        return args.force_after
    if args.timeout is not None:
        return args.timeout
    return (vm['down'] or 180) if args.cmd=='shutdown' else 300

def action_guard():
    # An active pve-guests.service is normal. Do not fight its boot/shutdown job.
    rc,state,_=run_cmd(['systemctl','show','pve-guests.service','--property=ActiveState','--value'],12)
    ensure(rc==0 and state.strip() in ('active','inactive'),
           'pve-guests 服务正在切换或状态异常，请等待系统的批量任务结束。')

def active_shutdown(node,vid,since):
    # A timeout of the local executable alone is NOT evidence of guest failure.
    active=api('/nodes/'+node+'/tasks','--source','active','--vmid',str(vid),timeout=12)
    if not isinstance(active,list):
        return False
    rows=[r for r in active if isinstance(r,dict) and str(r.get('id'))==str(vid)]
    if len(rows)!=1:
        return False
    job=rows[0]
    return (job.get('type')=='qmshutdown' and job.get('node',node)==node and
            int(job.get('starttime',0))>=int(since) and
            job.get('user')=='root@pam' and not job.get('endtime'))

def guest_timeout(text):
    # Never translate permission, configuration, storage or lock failures to power cuts.
    if re.search(r'(?i)\block(?:ed|ing)?\b|permission|access denied|authentication|migrat|quorum|'
                 r'backup|storage|configuration error|not authorized|invalid parameter|unknown option',text):
        return False
    return bool(re.search(
        r"(?im)VM quit/powerdown failed[^\n]*(?:time.?out|timed out)|"
        r"(?:qemu\s+)?guest agent (?:is )?not running|"
        r"(?:guest-shutdown|guest-ping|system_powerdown|shutdown failed|powerdown failed)[^\n]*(?:time.?out|timed out)|"
        r"timeout:\s*guest still running",text))

def remember_forced(run,vid):
    # One file per maintenance record, kept across retries and host reboot.
    with WRITE_LOCK:
        path=run/'shutdown-forced.txt'
        if exists(path):
            private(path)
        with path.open('ab') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(('%d\n'%vid).encode())
            f.flush()
            os.fsync(f.fileno())
        directory_sync(run)

def saved_forced(run):
    if not run or not exists(run/'shutdown-forced.txt'):
        return []
    path=run/'shutdown-forced.txt'
    private(path)
    return sorted({validate_vmid(x) for x in path.read_text().split()})

def fast_off(old,cur,node,args,run,argv,reply,metrics):
    vid=old['vmid']
    key=cur.get('instance')
    started=time.time()
    deadline=time.monotonic()+args.force_after
    hung=False
    try:
        rc,out,err=run_cmd(argv,args.force_after+5)
    except CommandTimeout:
        hung=True
        rc,out,err=124,'',''
    expected=not rc or hung or guest_timeout(out+'\n'+err)
    def check():
        seen=single(node,vid)
        kind,why=decision(old,seen,'shutdown')
        if kind=='done':
            return reply('ok' if expected else 'review','已关机' if expected else '命令失败但已停止，需核对任务')
        if kind!='todo':
            return reply('blocked',why)
        if not expected:
            return reply('failed','正常关机命令异常，未确认是客户机不响应，未强停')
        if not key or key!=seen.get('instance'):
            return reply('blocked','QEMU 进程已变化或不能核实，未强停')
        return None
    # Early success can mean asynchronous dispatch; a guest agent error can also
    # occur immediately. Respect the entire grace interval before considering stop.
    if time.monotonic()<deadline or not expected:
        result=check()
        if result:
            return result
    if HALT.wait(max(0,deadline-time.monotonic())):
        return reply('cancelled','收到中断，未强停')
    if hung and not active_shutdown(node,vid,started):
        result=check()
        return result or reply('blocked','本地 qm 命令超时，无法核实本次关机任务，未强停')
    action_guard()
    result=check()
    if result:
        return result
    if HALT.is_set():
        return reply('cancelled','收到中断，未强停')
    stop=['qm','stop',str(vid),'--timeout',str(args.stop_timeout)]
    if hung:
        stop.extend(['--overrule-shutdown','1'])
    event(run,action='shutdown',vmid=vid,result='stop-request',overrule=hung,timeout=args.stop_timeout)
    # Recheck VM identity, local ownership and the PID start time immediately
    # before invoking qm. Do not bypass PVE locks, HA or a changed guest.
    fresh=config_for(vid,ha_ids())
    if (restricted(dict(fresh,state='running')) or fresh['saved_ram'] or
        fresh['fingerprint']!=old['fingerprint'] or instance_key(vid,None)!=key):
        return reply('blocked','最后复核发现锁、HA、进程或配置变化，未强停')
    if HALT.is_set():
        return reply('cancelled','收到中断，未强停')
    metrics['force_attempted']=True
    note('VM %d 正常关机等待已到，正在请求 qm stop。'%vid)
    rc,_,_=run_cmd(stop,args.stop_timeout+20)
    end=time.monotonic()+10
    while True:
        seen=single(node,vid)
        kind,why=decision(old,seen,'shutdown')
        if kind=='done':
            if rc:
                return reply('review','qm stop 返回 %d，但已停止，需核对任务'%rc)
            metrics['force_confirmed']=True
            remember_forced(run,vid)
            return reply('ok','已请求强制停止并确认关机')
        if rc or kind!='todo' or seen.get('instance')!=key or time.monotonic()>=end or HALT.is_set():
            return reply('failed','强停未确认，qm stop 返回 %d，%s'%(rc,why))
        HALT.wait(1)


def power_one(old,node,args,run):
    vid=old['vmid']
    action=args.cmd
    goal='stopped' if action=='shutdown' else 'running'
    stamp=time.monotonic()
    attempted=False
    metrics=dict(force_attempted=False,force_confirmed=False)
    def reply(outcome,detail):
        return dict(vmid=vid,result=outcome,detail=clean(detail),attempted=attempted,**metrics,
                    seconds=round(time.monotonic()-stamp,1))
    try:
        cur=single(node,vid)
        kind,why=decision(old,cur,action)
        if kind=='done':
            return reply('already',why)
        if kind!='todo':
            return reply('blocked',why)
        if HALT.is_set():
            return reply('cancelled','已停止排队')
        if args.force_after is not None and old.get('instance') and cur.get('instance')!=old['instance']:
            return reply('blocked','与原记录的 QEMU 进程不符，本轮跳过')
        secs=item_timeout(old,args)
        argv=['qm','shutdown' if action=='shutdown' else 'start',str(vid),'--timeout',str(secs)]
        if action=='shutdown':
            argv.extend(['--forceStop','0'])
        event(run,action=action,vmid=vid,result='dispatch',timeout=secs)
        if HALT.is_set():
            return reply('cancelled','已停止排队')
        attempted=True
        if args.force_after is not None:
            return fast_off(old,cur,node,args,run,argv,reply,metrics)
        t0=time.monotonic()
        rc,stdout,stderr=run_cmd(argv,secs+60)
        end=t0+secs+10
        # Do not treat CLI acceptance as completion. Recheck this VM, then
        # repeat the full inventory once after all threads have finished.
        wait=1.0
        while True:
            seen=single(node,vid)
            k,reason=decision(old,seen,action)
            if k=='done':
                if rc:
                    return reply('review','qm 返回 %d，当前已%s，需核对任务记录'%(rc,NAMES[goal]))
                return reply('ok',reason)
            if rc or k=='review' or time.monotonic()>=end or HALT.is_set():
                break
            HALT.wait(min(wait,max(0.0,end-time.monotonic())))
            wait=min(6.0,wait*1.5)
        if rc:
            # Report a short diagnostic category, never a raw task dump.
            tail='超时' if re.search(r'time.?out|timed out',stderr+stdout,re.I) else '失败'
            return reply('failed','qm %s，返回 %d，当前%s，检查 PVE 任务日志'%(tail,rc,NAMES[seen['state']]))
        return reply('failed','目标状态未确认，'+reason)
    except (Problem,OSError,ValueError,KeyError,RuntimeError) as e:
        return reply('failed' if attempted else 'blocked',str(e))

def execute(plan,rec,args,run):
    selected=set(plan['groups']['todo'])
    orders=collections.defaultdict(list)
    for old in rec['vms']:
        if old['vmid'] in selected:
            orders[groupkey(old)].append(old)
    results=[]
    jobs=args.jobs
    total=len(selected)
    def report(r):
        results.append(r)
        event(run,action=args.cmd,**r)
        if not args.quiet or r['result'] not in ('ok','already'):
            note('[%d/%d] VM %-9s %-10s %5.1fs  %s'%(len(results),total,
                 r['vmid'],r['result'],r['seconds'],r['detail']))
    def drain(tasks,waitall=False):
        if not tasks:
            return
        finished,_=futures.wait(tasks,return_when=futures.ALL_COMPLETED if waitall else futures.FIRST_COMPLETED)
        for f in finished:
            tasks.remove(f)
            report(f.result())
    next_dispatch=0.0
    with futures.ThreadPoolExecutor(max_workers=jobs,thread_name_prefix='pve-power') as pool:
        for order in sorted(orders,reverse=args.cmd=='shutdown'):
            if HALT.is_set():
                break
            rows=sorted(orders[order],key=lambda r:r['vmid'])
            if not args.quiet:
                note('顺序组 %s  ·  %d 台  ·  最大并发 %d'%('未指定' if order==ORDER_LAST else order,len(rows),jobs))
            tasks=set()
            idx=len(results)
            for old in rows:
                if HALT.is_set():
                    break
                if len(tasks)>=jobs:
                    drain(tasks)
                delay=old['up'] if args.cmd=='restore' else 0
                if delay and tasks:
                    drain(tasks,True)
                if HALT.wait(max(0.0,next_dispatch-time.monotonic())):
                    break
                tasks.add(pool.submit(power_one,old,rec['host']['node'],args,run))
                next_dispatch=time.monotonic()+args.interval
                if delay:
                    drain(tasks,True)
                    if results[-1]['result'] not in ('ok','already'):
                        break
                    if len(results)<total and results[-1]['result']=='ok':
                        if not args.quiet:
                            note('VM %s 配置了启动延时，等待 %d 秒。'%(old['vmid'],delay))
                        HALT.wait(delay)
            drain(tasks,True)
            if any(r['result'] not in ('ok','already') for r in results[idx:]):
                if len(results)<total:
                    note('本顺序组存在未确认结果，后续顺序组暂缓执行。')
                break
    return results

def ids(title,values):
    if values:
        print('  %s (%d)'%(title,len(values)))
        for start in range(0,len(values),12):
            print('    '+' '.join(map(str,values[start:start+12])))

def print_plan(report,args):
    rec=report['record']
    header=report['header']
    plan=report['plan']
    counts=collections.Counter(x['state'] for x in rec['vms'] if not x['template'])
    print('节点  %s  ·  %s  ·  %s'%(rec['host']['node'],header,report['time']))
    if report['path']:
        print('状态  %s/state.json  ·  记录于 %s'%(report['path'],rec['created']))
    print('%s  运行 %d  ·  关机 %d  ·  暂停/挂起/未知 %d  ·  模板 %d'%(
          '原始清单' if report['path'] else '本机清单',counts['running'],counts['stopped'],
          counts['paused']+counts['suspended']+counts['unknown'],sum(v['template'] for v in rec['vms'])))
    groups=plan['groups']
    if args.force_after is not None:
        print('强停已启用  每台先等 %d 秒，仍未响应时允许 qm stop。可能丢失未写入的数据。'%args.force_after)
    if args.cmd in ('shutdown','restore'):
        print('目标  %s  ·  待处理 %d  ·  已符合 %d  ·  并发 %d  ·  提交间隔 %g 秒'%(
              ('先正常关机再按需强停' if args.force_after is not None else '正常关机') if args.cmd=='shutdown' else '按记录恢复开机',
              len(groups['todo']),len(groups['done']),args.jobs,args.interval))
    if args.cmd=='status' and report['path']:
        print('相比原始状态  ·  原运行且仍在运行 %d  ·  原运行但已关机 %d  ·  原关机但状态变化 %d'%(
              len(groups['done']),len(groups['todo']),len(groups['changed'])))
    if report['path']:
        print('启动记录  '+('宿主机已重启' if report['rebooted'] else '仍在同一次启动中'))
    if groups['excluded']:
        print('已排除 %d 台，不参与本次操作。'%len(groups['excluded']))
    if not args.quiet or args.all:
        if args.cmd in ('shutdown','restore'):
            ids('待关机 VMID' if args.cmd=='shutdown' else '待恢复 VMID',groups['todo'])
        elif args.cmd=='status' and report['path']:
            ids('原运行但当前停止的 VMID',groups['todo'])
    ids('原关机且当前设置 onboot=1，宿主机重启时可能被 PVE 启动',plan['autostart_off'])
    ids('原关机但当前状态变化，脚本不会自动开关这些 VM',groups['changed'])
    ids('记录后新增到本节点，未纳入操作',plan['added'])
    if args.all:
        print('  VMID        原状态    现状态    处理          名称')
    for row in plan['details']:
        if args.all or row['kind']=='review':
            print('  %-10s  %-9s %-9s %s  %s'%(row['vmid'],row['original'],row['current'],row['reason'],row['name']))
    if report.get('forced_history'):
        ids('本批已请求强停并确认关闭的 VMID（含以往重试）',report['forced_history'])
    if report.get('completed'):
        counts=collections.Counter(x['result'] for x in report['outcomes'])
        before='原运行名单中已关机' if args.cmd=='shutdown' else '原运行名单中已启动'
        changed='本轮关机成功' if args.cmd=='shutdown' else '本轮开机成功'
        print('执行结果  %s %d  ·  %s %d  ·  执行中已达目标 %d  ·  异常 %d'%(
            before,report['matched_before'],changed,counts['ok'],counts['already'],len(report['failed'])))
        print('原关机名单  保持关机 %d  ·  当前状态变化 %d'%(len(groups['off']),len(groups['changed'])))
        if args.force_after is not None:
            print('本轮  正常关机 %d  ·  请求强停 %d  ·  强停后确认关闭 %d'%(
                report['graceful_count'],len(report['force_attempted']),len(report['force_confirmed'])))
            ids('强停后未确认或有异常的 VMID',sorted(set(report['force_attempted'])-set(report['force_confirmed'])))
        ids('失败或需核实的 VMID',report['failed'])
        ids('未提交的 VMID',report['unsubmitted'])
    if args.cmd=='shutdown' and report.get('completed'):
        if plan['active_local']:
            ids('本机仍活动或待核实的 VMID，包含排除项',plan['active_local'])
            print('注意  本节点尚有活动或状态未确认的虚拟机。')
        else:
            print('复查  本节点未见仍在运行的 QEMU 虚拟机。')
        print('脚本不会重启宿主机。恢复时执行 '+CLI+' restore --apply')
    if args.cmd=='restore' and report.get('completed'):
        print('复查只确认 PVE 电源状态。还需核实客户机和应用是否就绪。')
        if not report['exit_code']:
            print('确认本次维护结束后，可执行 '+CLI+' archive --apply 保留历史并结束本批。')
    print('结论  '+report['conclusion']+'  [exit %d]'%report['exit_code'],flush=True)

def outcome(report,args):
    if args.json:
        print(json.dumps(report,ensure_ascii=False,indent=2),flush=True)
    else:
        print_plan(report,args)
    return report['exit_code']

def handle_signal(sig,frame):
    HALT.set()

def timer_option(minimum,maximum):
    def parse(value):
        val=int(value)
        if not minimum<=val<=maximum:
            raise argparse.ArgumentTypeError('取值范围 %d 到 %d'%(minimum,maximum))
        return val
    return parse

def parse_args():
    p=argparse.ArgumentParser(prog=CLI,allow_abbrev=False,description='PVE 本机 QEMU 批量维护。先保存运行和关机清单，再按原名单恢复。',
        epilog='不操作 LXC，不改 onboot，不解除锁。只有显式 --fast 或 --force-after 配合 --apply 才允许强停。返回码 0 成功或正常预览，1 未完全匹配，2 命令或记录异常，130 中断。')
    p.add_argument('cmd',nargs='?',default='status',
        choices=['save','record','snapshot','shutdown','restore','start','status','archive'],
        help='save 保存本机清单，shutdown 正常关机，restore/start 恢复开机，status 对比，archive 结束本批并保留历史')
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--apply','--yes',action='store_true',help='执行关机、恢复或归档。未指定时只预览，save 默认写状态文件')
    mode.add_argument('--dry-run',action='store_true',help='只读预览，包括 save')
    p.add_argument('-j','--jobs','--threads',type=timer_option(1,32),help='并发数 1-32，关机默认 8，恢复默认 4')
    p.add_argument('--timeout',type=timer_option(1,86400),help='传给 qm 的秒数，关机默认按 startup.down 或 180 秒，开机默认 300 秒')
    p.add_argument('--fast',action='store_true',help='快速关机，默认 16 并发，先等 20 秒再对未响应的 VM 强停。可能丢失数据')
    p.add_argument('--force-after',type=timer_option(1,86400),metavar='SECONDS',help='显式允许正常关机等待指定秒数后强停，可配合 --fast')
    p.add_argument('--stop-timeout',type=timer_option(1,600),help='传给 qm stop 的等待秒数，默认 10')
    p.add_argument('--interval',type=float,help='同组任务提交间隔秒数，开机默认 0.5，关机默认 0')
    p.add_argument('--only','--vmids',help='建立新记录时限定 VMID，例如 101,103-110')
    p.add_argument('--exclude',help='建立新记录时排除 VMID，例如 101,103-110')
    p.add_argument('--all',action='store_true',help='逐台显示原始状态和当前状态，不改变操作范围')
    p.add_argument('--quiet',action='store_true',help='仅打印汇总和异常')
    p.add_argument('--json',action='store_true',help='将结构化结果写到标准输出，进度写到标准错误')
    args=p.parse_args()
    args.cmd={'record':'save','snapshot':'save','start':'restore'}.get(args.cmd,args.cmd)
    if args.cmd!='shutdown' and (args.fast or args.force_after is not None or args.stop_timeout is not None):
        p.error('强停参数仅用于 shutdown')
    if args.timeout is not None and args.force_after is not None:
        p.error('请使用 --force-after 或 --timeout 其中一个指定正常关机等待时间')
    if args.fast and args.force_after is None:
        args.force_after=args.timeout or 20
    if args.stop_timeout is not None and args.force_after is None:
        p.error('--stop-timeout 需要 --fast 或 --force-after')
    args.stop_timeout=args.stop_timeout or 10
    if args.jobs is None:
        args.jobs=16 if args.fast else 8 if args.cmd=='shutdown' else 4
    if args.interval is None:
        args.interval=0.5 if args.cmd=='restore' else 0
    if not math.isfinite(args.interval) or not 0<=args.interval<=600:
        p.error('--interval 取值范围 0 到 600 秒')
    if (args.only is not None or args.exclude is not None) and args.cmd not in ('save','shutdown'):
        p.error('请在 save 或第一次 shutdown 建立名单时指定 --only 和 --exclude，后续沿用该名单。')
    return args

def perform(args):
    host=node_info()
    action=args.cmd
    if action in ('restore','archive') and not exists(ROOT):
        raise Problem('本机没有维护状态目录，拒绝猜测开机名单。')
    mutating=(action=='save' and not args.dry_run) or (args.apply and action in ('shutdown','restore','archive'))
    with lock_record(mutating):
        run,rec,phase=current(host)
        if action=='save' and rec:
            raise Problem('已有活动记录，禁止覆盖 '+str(run/'state.json')+'。请用 status 或 restore，确认已结束后可执行 archive --apply。')
        if action in ('restore','archive'):
            ensure(rec,'没有活动记录，拒绝猜测开机名单。请先确认当前节点和 '+str(ROOT)+'。')
        if rec and action=='shutdown':
            ensure(phase!='restore','已经进入恢复阶段，拒绝再次关机。先用 status 检查本次维护。')
            ensure(host['boot']==rec['host']['boot'],'宿主机已经重启，禁止用旧批次再次关机。请执行 restore。')
            if args.only is not None or args.exclude is not None:
                ensure(args.only==rec.get('only') and args.exclude==rec.get('exclude'),
                       '本批已经保存操作范围，不可在重试时修改名单。')
        if mutating and action in ('shutdown','restore'):
            action_guard()
        live=inventory(host['node'])
        fresh=rec is None
        if fresh:
            rec=draft(host,live,args)
        if not run and mutating and action in ('save','shutdown'):
            run=save_record(rec)
            run,rec,phase=current(host)
            ensure(run and rec,'无法重新读回原始记录，停止操作。')
            note('已保存关机前状态  '+str(run/'state.json'))
        target='shutdown' if action=='shutdown' else 'restore'
        plan=build_plan(rec,live,target)
        title={'shutdown':'批量正常关机','restore':'按记录恢复开机','save':'保存电源状态',
               'status':'原始状态对比' if not fresh else '当前电源状态','archive':'归档本次状态'}[action]
        if args.force_after is not None:
            title='批量快速关机'
        report=dict(schema_version=2,action=action,header=title,time=now(),path=str(run) if run else None,
                    jobs=args.jobs,force_after=args.force_after,forced_history=saved_forced(run),
                    record=rec,phase=phase,rebooted=host['boot']!=rec['host']['boot'],plan=plan,
                    completed=False,exit_code=0,conclusion='')
        if action=='save':
            report['conclusion']='仅预览，未写入文件' if not mutating else '已记录全部 VM 状态，尚未执行开关机'
            return outcome(report,args)
        if action=='status':
            if fresh:
                report['conclusion']='没有活动记录，当前仅显示本机状态'
            else:
                g=plan['groups']
                diff=any(g[k] for k in ('todo','review','changed')) or bool(plan['added'])
                report['exit_code']=int(diff)
                report['conclusion']='清单存在差异或待核实项' if diff else '操作范围内的 VM 电源状态与记录相符'
            return outcome(report,args)
        if not mutating:
            report['header']=title+'预览'
            report['conclusion']='仅预览，未执行任何变更。确认后加 --apply'
            return outcome(report,args)
        if action=='archive':
            event(run,action='archive',phase=phase)
            (ROOT/'active.json').unlink()
            directory_sync(ROOT)
            report['conclusion']='已结束此批，历史记录保留，未改变 VM 状态'
            return outcome(report,args)
        if HALT.is_set():
            raise Problem('已收到中断，未发出电源命令。')
        ensure(run and phase,'未保存初始清单，拒绝执行。')
        # Read a durable record before every batch. Never overwrite state.json.
        changed=plan['groups']['todo']
        report['matched_before']=len(plan['groups']['done'])
        if changed or action=='restore':
            write_data(run/'phase',(action+'\n').encode())
            report['phase']=action
        event(run,action=action,result='begin',jobs=args.jobs,count=len(changed),force_after=args.force_after)
        if args.force_after is not None:
            note('警告  每台正常关机等待 %d 秒，超时且复核通过后请求强制停止，可能丢失数据。'%args.force_after)
        note('%s  ·  目标 %d 台  ·  并发 %d  ·  记录 %s'%(title,len(changed),args.jobs,run))
        if plan['autostart_off']:
            note('注意  原关机清单中有 %d 台当前 onboot=1，宿主机重启后请核对。'%len(plan['autostart_off']))
        results=execute(plan,rec,args,run)
        not_dispatched=sorted(set(changed)-{x['vmid'] for x in results})
        failed=sorted(x['vmid'] for x in results if x['result'] not in ('ok','already'))
        report.update(outcomes=results,planned=changed,unsubmitted=not_dispatched,failed=failed,
            forced_history=saved_forced(run),
            force_attempted=sorted(x['vmid'] for x in results if x['force_attempted']),
            force_confirmed=sorted(x['vmid'] for x in results if x['force_confirmed']),
            graceful_count=sum(x['result']=='ok' and not x['force_attempted'] for x in results) if action=='shutdown' else None)
        try:
            final=build_plan(rec,inventory(host['node']),target)
        except Exception:
            event(run,action=action,result='final-inventory-failed')
            raise
        report.update(completed=True,plan=final,time=now())
        g=final['groups']
        unresolved=sorted(set(failed+not_dispatched+g['todo']+g['review']+g['changed']+final['added']))
        code=130 if HALT.is_set() else int(bool(unresolved))
        report['exit_code']=code
        report['conclusion']=('已中断，请复查并按原名单重试' if code==130 else
                '仍有未完成或待核实项，原始记录已保留' if code else
                '本批关机目标已确认' if action=='shutdown' else '本批原运行名单已恢复，原关机 VM 未执行开机')
        summary={k:v for k,v in report.items() if k!='record'}
        summary['unresolved']=unresolved
        write_data(run/(action+'-result.json'),serialize(summary))
        write_data(run/(action+'-review.txt'),''.join(str(v)+'\n' for v in unresolved).encode())
        event(run,action=action,result='end',exit_code=code,unresolved=unresolved)
        return outcome(report,args)

def main():
    os.umask(0o077)
    args=parse_args()
    for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,handle_signal)
    try:
        return perform(args)
    except (Problem,ValueError,KeyError,RuntimeError,OSError,TypeError,OverflowError) as exc:
        code=130 if HALT.is_set() else 2
        reason=clean(exc,380) or type(exc).__name__
        if args.json:
            print(json.dumps(dict(exit_code=code,error=reason),ensure_ascii=False))
        else:
            note('未完成  '+reason+'  [exit %d]'%code)
            if args.apply and args.cmd in ('shutdown','restore'):
                note('如有任务已提交，请核查 PVE 任务记录并运行 '+CLI+' status --all。')
        return code

if __name__=='__main__':
    sys.exit(main())
PVE_VM_POWER
