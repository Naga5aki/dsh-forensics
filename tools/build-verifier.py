"""Build only from the pinned Debian 12 test medium. Never touches subject images."""
import hashlib, json, os, subprocess, sys, zipfile
from pathlib import Path
SOURCE='06f0e7904322c951caf891ca241144c3977749d6fbee9365c31f780918b6ca67'
ARCHIVE='faf09e918ea897799484a41e5a8f64be2f697f47b99c50f6da054613276b6e4b18bfd865cdef6452efb9b9b2138545c125c92d0760f867c6393f947b51afcf44'
OFFSET,LENGTH=134217728,3085959168
UNIT="""[Unit]
Description=DSH offline disk verification
DefaultDependencies=no
Requires=sysinit.target
After=sysinit.target systemd-udev-trigger.service
Conflicts=shutdown.target
Before=shutdown.target

[Service]
Type=oneshot
TimeoutStartSec=infinity
TimeoutStopSec=10s
PrivateNetwork=true
ProtectHome=true
NoNewPrivileges=true
ExecStart=/usr/bin/python3 -I -B -S /usr/local/sbin/guest_collector.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
StandardInput=null
StandardOutput=journal+console
StandardError=journal+console
"""
GRUB="""set default=0
set timeout=0
menuentry 'DSH offline verification' {
    linux /boot/vmlinuz-6.1.0-58-amd64 root=PARTUUID=195dfc1d-c2be-49a8-988c-0a189e1b67f0 ro rootfstype=ext4 rootwait console=tty0 console=ttyS0,115200n8 consoleblank=0 noresume raid=noautodetect rd.md=0 systemd.gpt_auto=0 rd.systemd.gpt_auto=0 systemd.unit=dfir-verify.service systemd.show_status=no systemd.mask=systemd-networkd.service fstab=no fsck.mode=skip panic=30 quiet
    initrd /boot/initrd.img-6.1.0-58-amd64
}
"""
def require(condition,why):
    if not condition:raise ValueError(why)

def sha(path,alg='sha256'):
    h=hashlib.new(alg)
    with path.open('rb') as f:
        while b:=f.read(8388608):h.update(b)
    return h.hexdigest()

def transfer(src,dest,n):
    while n:
        chunk=src.read(min(n,8388608))
        require(len(chunk)>0,'unexpected end of source')
        dest.write(chunk)
        n-=len(chunk)

def main():
    require(len(sys.argv) in (2,3),'usage: python -I -B tools/build-verifier.py <existing media path> [WSL distro]')
    lib=Path(__file__).resolve().parent.parent/'lib'
    media=Path(sys.argv[1]).resolve(strict=True)
    require(media.is_dir() and media.name=='media','Use the designated test medium directory')
    dep=media.parent/'py'
    disk=media/'disk.raw'
    require(sha(disk)==SOURCE,'unexpected base disk')
    archive=media/'debian-12-generic-amd64.tar.xz'
    require(sha(archive,'sha512')==ARCHIVE,'unexpected Debian archive')
    known=media/'verifier-build.json'
    old=json.loads(known.read_text('utf8')) if known.exists() else {}
    target=media/'verify-debian.img'
    for f in [media/n for n in ['verify-root.ext4','dfir-verify.service','dfir-grub.cfg','dfir-parsers.zip','verify-debian.img','verifier-build.json','dfir-debugfs.cmd']]:
        require(not f.is_symlink() and (not f.exists() or (f.is_file() and f.stat().st_nlink==1)),'unexpected output path')
    if target.exists():require(sha(target)==old.get('sha256'),'refuse to replace an unknown disk')
    root=media/'verify-root.ext4'
    if root.exists():
        with disk.open('rb') as f:
            f.seek(OFFSET)
            a=hashlib.sha256()
            for i in range(0,LENGTH,8388608):a.update(f.read(min(LENGTH-i,8388608)))
        require(sha(root) in [a.hexdigest(),old.get('rootSha256')],'refuse to replace an unknown partition')
    with disk.open('rb') as fd,root.open('wb') as out:
        fd.seek(OFFSET)
        transfer(fd,out,LENGTH)
    (media/'dfir-verify.service').write_bytes(UNIT.encode('ascii'))
    (media/'dfir-grub.cfg').write_bytes(GRUB.encode('ascii'))
    package=media/'dfir-parsers.zip'
    with zipfile.ZipFile(package,'w',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('dissect/',b'')
        for name in ('dissect/util','dissect/ntfs','dissect/regf','dissect/cstruct','dissect/eventlog','defusedxml'):
            p=dep/name
            require(p.is_dir() and not p.is_symlink(),'missing parser '+name)
            for f in sorted(p.rglob('*.py')):
                require(not f.is_symlink() and f.resolve().is_relative_to(dep),'unsafe parser path')
                z.write(f,f.relative_to(dep).as_posix())
    def wsl(p):
        if os.name!='nt':return str(p)
        return '/mnt/'+p.drive[0].lower()+p.as_posix()[2:]
    files={lib/f:'/usr/local/sbin/'+f for f in ('guest_collector.py','disk_probe.py','disk_files.py','ewf_reader.py')}
    files.update({package:'/usr/local/sbin/dfir-parsers.zip',media/'dfir-verify.service':'/etc/systemd/system/dfir-verify.service',media/'dfir-grub.cfg':'/boot/grub/grub.cfg'})
    cmd=['rm /boot/grub/grub.cfg']
    for source,guest in files.items():
        require(not any(x in str(source) for x in ['"','\n','\r']),'unsafe input path')
        cmd.append('write "'+wsl(source)+'" '+guest)
        cmd.append('set_inode_field '+guest+' mode 0100644')
    batch=media/'dfir-debugfs.cmd'
    batch.write_bytes(('\n'.join(cmd)+'\n').encode('utf8'))
    def debug(*args):
        command=['/usr/sbin/debugfs',*args,wsl(root)]
        if os.name=='nt':
            command=[str(Path(os.environ['SystemRoot'])/'System32'/'wsl.exe'),'-d',sys.argv[2] if len(sys.argv)==3 else 'kali-linux','--exec',*command]
        return subprocess.run(command,capture_output=True,timeout=180,check=True)
    ret=debug('-w','-f',wsl(batch))
    require(len(ret.stderr.splitlines())<=1,ret.stderr.decode(errors='replace')[:640])
    for source,guest in files.items():
        got=debug('-R','cat '+guest).stdout
        require(hashlib.sha256(got).hexdigest()==sha(source),'guest member mismatch '+guest)
    with disk.open('rb') as src,target.open('wb') as out,root.open('rb') as part:
        transfer(src,out,OFFSET)
        transfer(part,out,LENGTH)
        src.seek(OFFSET+LENGTH)
        transfer(src,out,disk.stat().st_size-OFFSET-LENGTH)
    report=dict(sha256=sha(target),rootSha256=sha(root),bytes=target.stat().st_size,source=SOURCE,archive=ARCHIVE,files={q:sha(p) for p,q in files.items()})
    known.write_text(json.dumps(report,indent=2),'utf8')
    print(report['bytes'],report['sha256'],len(files),'verified guest files')
if __name__=='__main__':main()