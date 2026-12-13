"""Read declared library versions and actual DEX class definitions in the WSL sandbox."""
import hashlib, json, re, stat, struct, sys, zipfile, zlib
from pathlib import Path

# These namespaces are leads, not attribution of a provider or of runtime use.
NAMESPACES = {
    'androidx': 'AndroidX', 'com.google.android.material': 'Material Components',
    'com.bumptech.glide': 'Glide', 'okhttp3': 'OkHttp', 'okio': 'Okio',
    'com.google.gson': 'Gson', 'retrofit2': 'Retrofit', 'kotlinx.coroutines': 'Kotlin coroutines',
    'com.google.firebase': 'Firebase', 'com.google.android.gms': 'Google Play services',
    'com.tencent.mm.opensdk': 'WeChat Open SDK', 'com.umeng': 'Umeng',
    'com.amap.api': 'AMap', 'com.baidu.mapapi': 'Baidu Maps', 'com.alipay.sdk': 'Alipay SDK',
    'com.xiaomi.mipush': 'Mi Push', 'cn.jpush': 'JPush', 'com.facebook': 'Facebook',
}

def require(ok):
    if not ok:
        raise ValueError('Unverified APK member or DEX layout')

def definitions(data):
    # https://source.android.com/docs/core/runtime/dex-format
    n = len(data)
    u32 = lambda off: struct.unpack_from('<I', data, off)[0]
    require(n >= 112 and re.fullmatch(rb'dex\n0(?:35|37|38|39|40)\x00', data[:8]))
    require(u32(32) == n and u32(36) == 112 and u32(40) == 0x12345678)
    require(zlib.adler32(data[12:]) == u32(8) and hashlib.sha1(data[32:]).digest() == data[12:32])
    def table(at, width):
        count, off = u32(at), u32(at + 4)
        require(count <= 2000000 and (not count or off >= 112 and off % 4 == 0 and off + width * count <= n))
        return count, off
    ns, strings = table(56, 4)
    nt, types = table(64, 4)
    nc, classes = table(96, 32)
    require(nc <= nt <= 65536)
    seen = set()
    for i in range(nc):
        at = classes + 32 * i
        ti = u32(at)
        require(ti < nt and ti not in seen)
        seen.add(ti)
        si = u32(types + 4 * ti)
        require(si < ns)
        off = u32(strings + 4 * si)
        require(112 <= off < n)
        for _ in range(5):
            require(off < n)
            v = data[off]
            off += 1
            if not v & 128:
                break
        require(v < 128)
        end = data.find(b'\0', off, min(n, off + 8192))
        require(end > off + 2 and data[off] == 76 and data[end-1] == 59)
        yield data[off+1:end-1].replace(b'/', b'.'), at


def classes_digest(names):
    return hashlib.sha256(b'\0'.join(sorted(names))).hexdigest()

def baksmali(file, digest):
    # Independent parser in the existing read-only sandbox. Do not load app code.
    import subprocess, tempfile
    jvms = [p for p in Path('/usr/lib/jvm').glob('java-*-openjdk-*/bin/java')
            if p.is_file() and p.parts[4].split('-')[1] in ('17','21','25')]
    require(jvms)
    java = max(jvms, key=lambda p: int(p.parts[4].split('-')[1]))
    jars = ['antlr3-runtime','baksmali','dexlib2','guava','jcommander','smali-util']
    cp = ':'.join('/usr/share/java/'+s+'.jar' for s in jars)
    cmd = [str(java), '-XX:+UseSerialGC', '-XX:ActiveProcessorCount=2','-XX:MaxMetaspaceSize=128m',
           '-XX:ReservedCodeCacheSize=48m','-Xmx384m','-Duser.home=/tmp','-Djava.awt.headless=true',
           '-cp',cp,'org.jf.baksmali.Main','list']
    def lines(args):
        with tempfile.TemporaryFile() as f:
            subprocess.run(cmd+args,stdin=subprocess.DEVNULL,stdout=f,check=True,timeout=30)
            require(f.tell() <= 32*1024**2)
            f.seek(0)
            return f.read().splitlines()
    files = lines(['dex',str(file)])
    require(0 < len(files) <= 16 and len(set(files)) == len(files))
    rows, totals = [], {}
    for entry in files:
        require(re.fullmatch(rb'classes(?:[2-9]|[1-9]\d+)?\.dex',entry))
        path = entry.decode('ascii')
        raw = lines(['classes',str(file)+'/'+path])
        require(len(raw) <= 65536 and all(re.fullmatch(rb'L[^;\x00]{1,8192};',s) for s in raw))
        names = [s[1:-1].replace(b'/',b'.') for s in raw]
        rows.append(dict(path=path,classes=len(names),namesSha256=classes_digest(names)))
        for prefix in NAMESPACES:
            n = sum(s.startswith(prefix.encode('ascii')+b'.') for s in names)
            if n:
                totals[prefix] = totals.get(prefix,0)+n
    return dict(program='baksmali list classes',apkSha256=digest,dex=rows,
                classCount=sum(s['classes'] for s in rows),namespaceCounts=totals)

def scan(file, review=False):
    require(file.parent == Path('/evidence') and file.is_file() and file.suffix.lower() == '.apk')
    require(0 < file.stat().st_size <= 1024**3)
    with file.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if review:
        return baksmali(file, digest)
    components, hints, dex = [], {}, []
    definitions_seen = 0
    skipped = 0
    with zipfile.ZipFile(file) as z:
        all_entries = z.infolist()
        require(len(all_entries) <= 100000 and len({x.filename for x in all_entries}) == len(all_entries))
        require(all(x.filename == x.orig_filename for x in all_entries))
        require('AndroidManifest.xml' in z.namelist())
        def member(x, limit):
            require(0 < x.file_size <= limit and x.compress_size <= limit + 65536 and not x.flag_bits & 1)
            require(stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG) and x.compress_type in (0, 8))
            with z.open(x) as f:
                raw = f.read(limit+1)
            require(len(raw) == x.file_size and zlib.crc32(raw) == x.CRC)
            return raw
        for x in all_entries:
            match = re.fullmatch(r'META-INF/([a-zA-Z0-9.][a-zA-Z0-9.-]{0,119})_([a-zA-Z0-9][a-zA-Z0-9._-]{0,119})\.version', x.filename)
            if not match:
                continue
            if len(components) >= 256 or x.file_size > 256 or not x.file_size:
                skipped += 1
                continue
            raw = member(x, 256)
            version = raw.strip()
            if not re.fullmatch(rb'[0-9][0-9a-zA-Z._+-]{0,79}',version):
                skipped += 1
                continue
            components.append(dict(coordinate=':'.join(match.groups()),version=version.decode('ascii'),
                                   path=x.filename,sha256=hashlib.sha256(raw).hexdigest()))
        files = [x for x in all_entries if re.fullmatch(r'classes(?:[2-9]|[1-9]\d+)?\.dex', x.filename)]
        require(len(files) <= 64 and sum(x.file_size for x in files) <= 256 * 1024**2)
        lookup = {k.encode('ascii'): (k,v) for k,v in NAMESPACES.items()}
        for x in files:
            try:
                data = member(x, 96 * 1024**2)
                local, names = {}, []
                for name, offset in definitions(data):
                    names.append(name)
                    parts = name.split(b'.', 5)
                    for level in range(1, len(parts)):
                        key = b'.'.join(parts[:level])
                        if key not in lookup:
                            continue
                        prefix, label = lookup[key]
                        row = local.setdefault(prefix,dict(namespace=prefix,library=label,classes=0,
                                                           dex=x.filename,classDefOffset=offset))
                        row['classes'] += 1
                dex.append(dict(path=x.filename,classes=len(names),namesSha256=classes_digest(names),sha256=hashlib.sha256(data).hexdigest()))
                for key,row in local.items():
                    if key in hints:
                        hints[key]['classes'] += row['classes']
                    else:
                        hints[key] = row
                definitions_seen += len(names)
            except (ValueError, zipfile.BadZipFile, NotImplementedError, zlib.error):
                skipped += 1
    return dict(program='zipfile + DEX class_defs',apkSha256=digest,versions=components,
                versionCount=len(components),dex=dex,classCount=definitions_seen,namespaces=list(hints.values()),
                skipped=skipped,dexFiles=len(files),dexChecked=bool(files) and len(dex)==len(files),
                scope='META-INF version declarations and selected DEX namespaces only')

if __name__ == '__main__':
    print(json.dumps(scan(Path(sys.argv[2]), sys.argv[1] == 'apk_dex_list'), ensure_ascii=True, separators=(',',':')))
