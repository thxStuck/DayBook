import calendar
import csv
import datetime
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from install import ROOT, DOTNET, library
import databases

csv.field_size_limit(sys.maxsize)
EPOCH = 116444736000000000
TOOLS = {'LNK':'LECmd', 'Jump Lists':'JLECmd', 'Prefetch':'PECmd', 'Recycle Bin':'RBCmd',
         'NTFS':'MFTECmd', 'RecentFileCache':'RecentFileCacheParser', 'SQLite':'SQLECmd',
         'SRUM':'SrumECmd', 'UAL':'SumECmd', 'Timeline':'WxTCmd'}
TIME_FIELDS = ('TraceFileTime','SrumTimeUTC','LastAccess','LastSeen','FirstSeen','InsertDate','DeletedOn','RunTime','LastRun','LastRunTime','LastExecuted','LastWriteTimestamp','LastWriteTime',
               'LastModified','LastWrite','TimeStamp','Timestamp','UpdateTimestamp','StartTime',
               'LastAccessed','Modified0x10','LastModified0x10','Created0x10','TargetModified',
               'TargetCreated','Created','Modified','EventTime','Accessed','LastVisitTime')
ENV = dict(PATH='/usr/bin:/bin', HOME=str(Path.home()), TZ='UTC', LANG='en_US.UTF-8',
           DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1', DOTNET_CLI_UI_LANGUAGE='en-US')


def event_time(fields, fallback):
    for field in TIME_FIELDS:
        value = fields.get(field)
        if not value:
            continue
        try:
            if field in ('TraceFileTime','LastAccess','LastSeen','FirstSeen','InsertDate') and value.isdigit() and 0 < int(value) < 2650467744000000000:
                return int(value), field
            if field in ('LastWrite','Timestamp') and value.isdigit() and len(value) <= 10:
                return EPOCH + int(value)*10000000, field

            match = re.fullmatch(r'(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?', value)
            if match:
                dt = datetime.datetime.fromisoformat(match[1]+(match[3] or '').replace('Z','+00:00'))
                ticks = EPOCH + calendar.timegm(dt.utctimetuple())*10000000 + int(((match[2] or '')+'0000000')[:7])
                if ticks > 0:
                    return ticks, field
        except (ValueError, OverflowError):
            continue

    column = {'visits':'visit_time', 'urls':'last_visit_time'}.get(fields.get('ArtifactTable'))
    if column and re.fullmatch(r'[0-9]{1,18}',fields.get(column,'')) and 0 < int(fields[column]) < 265046774400000000:
        return int(fields[column])*10, column+' (Chromium)'
    table = fields.get('ArtifactTable')
    column = {'moz_places':'last_visit_date','moz_historyvisits':'visit_date','Activity':'StartTime'}.get(table)
    if column and re.fullmatch(r'[1-9][0-9]{0,17}',fields.get(column,'')):
        ticks = EPOCH + int(fields[column])*(10000000 if table == 'Activity' else 10)
        if ticks < 2650467744000000000:
            return ticks, column+' (Unix)'
    return fallback, 'SourceMTime (event time unknown)'


def invoke(args, folder, out):
    err = folder/'stderr.txt'
    with out.open('wb') as stdout, err.open('wb') as stderr:
        proc = subprocess.Popen(args, cwd=folder, stdin=subprocess.DEVNULL, stdout=stdout,
                                stderr=stderr, env=dict(ENV, TMPDIR=str(folder)), start_new_session=True)
        try:
            code = proc.wait(timeout=3600)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
    with err.open('rb') as f:
        msg = f.read(1500).decode('utf-8','replace')
    if code:
        return 'exit %s '%code + msg[:280]
    return next((s[:240] for s in msg.splitlines() if re.search(r'error|fail|damaged|mismatch', s, re.I)), '')


def fragments(path):

    if path.stat().st_size < 80:
        return
    with path.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        pos = 0
        while True:
            pos = buf.find(b'nk', pos+1)
            if pos < 0 or pos+76 >= len(buf):
                break
            if pos%8 != 4:
                continue
            length = abs(struct.unpack_from('<i', buf, pos-4)[0])
            size = struct.unpack_from('<H', buf, pos+72)[0]
            if not (0 < size <= 1024 and length%8 == 0 and length >= 80+size and pos+76+size <= len(buf)):
                continue
            name = buf[pos+76:pos+76+size].decode('latin1' if buf[pos+2]&32 else 'utf-16le', 'replace')
            if name.isprintable():
                yield dict(KeyName=name, ByteOffset=str(pos), Confidence='Unverified NK fragment')


def csv_rows(out):
    for file in sorted(out.rglob('*.csv')):
        with file.open(encoding='utf-8-sig', errors='replace', newline='') as f:
            reader = csv.reader(f)
            cols = next(reader,[])
            for row in reader:
                if not row:
                    continue
                fields = {'ArtifactTable':re.sub(r'^\d{14,}_','',file.name)}
                for i, v in enumerate(row):
                    key = cols[i].strip() if i<len(cols) else ''
                    if not key or key.startswith(('@','Artifact')) or key in fields:
                        key = 'Column'+str(i+1)+'_'+key
                    fields[key] = v
                yield fields


def staged_copy(src, dst, hash_files):
    if src.is_symlink() or not src.is_file():
        raise ValueError('Not a regular file')
    stat = src.stat()
    shutil.copyfile(src,dst)
    os.utime(dst, ns=(stat.st_atime_ns,stat.st_mtime_ns))
    if not hash_files:
        return ''
    digest = hashlib.sha256()
    with dst.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024*1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def emit_row(rows,index,number,tool,fields,fallback):
    ticks, basis = event_time(fields, fallback)
    data = json.dumps(dict(tool=tool,basis=basis,fields=fields), ensure_ascii=False, separators=(',',':')).encode()
    index.write(struct.pack('<qIQI',ticks,number,rows.tell(),len(data)))
    rows.write(data)
    return int(basis.startswith("SourceMTime"))


def bulk(items, ids, work, hash_files):


    tool = TOOLS[items[ids[0]]['kind']]
    dll = library(ROOT,tool)
    if len(ids)<2 or not DOTNET or not dll.exists():
        return {}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        stage, out = folder/'input', folder/'csv'
        out.mkdir()
        by_path = {}
        cache = {}
        for i in ids:
            src = Path(items[i]['path'])
            dst = stage/str(i)/src.name
            dst.parent.mkdir(parents=True)
            digest = staged_copy(src,dst,hash_files)
            by_path[dst.resolve()] = (i,src)
            cache[i] = (dict(**items[i],size=dst.stat().st_size,sha256=digest,records=0,sourceTimeRows=0,companions=[],runs=[]),
                        dst.stat().st_mtime_ns//100+EPOCH,[])
        if invoke([DOTNET,dll,'-d',stage,'--csv',out,'--co','false'],folder,folder/'log'):
            return {}
        for fields in csv_rows(out):
            path = fields.get('SourceFile') or fields.get('SourceName') or fields.get('SourceFilename')
            if not path or Path(path).resolve() not in by_path:
                return {}
            i,src = by_path[Path(path).resolve()]
            cache[i][2].append({k:v.replace(path,str(src)).replace('\x00','\\0') for k,v in fields.items()})
        return {i:data for i,data in cache.items() if data[2]}


def parse(item, number, rows, index, hash_files, reports):
    original, kind = Path(item['path']), item['kind']
    result = dict(path=str(original), kind=kind, size=0, sha256='', records=0, sourceTimeRows=0, runs=[], companions=[])
    with tempfile.TemporaryDirectory(dir=Path(rows.name).parent) as tmp:
        folder = Path(tmp)
        stage = folder/'input'
        stage.mkdir()
        source = stage/original.name
        result['sha256'] = staged_copy(original,source,hash_files)
        result['size'] = source.stat().st_size
        if not result['size']:
            result['status'] = 'empty'
            result['runs'].append(dict(tool='DayBook', rows=0, note='Zero-byte file'))
            return result
        fallback = source.stat().st_mtime_ns//100 + EPOCH
        name = source.name.lower()
        if kind in ('Registry', 'SQLite', 'Timeline', 'SRUM', 'UAL'):
            for side in original.parent.iterdir():
                lower = side.name.lower()
                suffixes = ('.log1','.log2','.log') if kind == 'Registry' else ('-wal','-shm','-journal')
                if lower in [name+s for s in suffixes] or (kind in ('SRUM','UAL') and lower.endswith(('.log','.jrs','.chk'))):
                    if side.is_file() and not side.is_symlink():
                        result['companions'].append(dict(path=str(side), sha256=staged_copy(side,stage/side.name,hash_files)))
        def clean(value):
            return value.replace(str(ROOT),'ArtifactTools').replace(str(HERE),'WindowsTools').replace(str(source),str(original)).replace(str(stage),str(original.parent)).replace('\x00','\\0')
        def emit(tool, fields):
            result["sourceTimeRows"] += emit_row(rows,index,number,tool,fields,fallback)
            result['records'] += 1
        def run(tool, action):
            before = result['records']
            try:
                note = action() or ''
            except (ValueError, OSError, csv.Error, subprocess.SubprocessError) as exc:
                note = str(exc)
            count = result['records']-before
            result['runs'].append(dict(tool=tool, rows=count, note=clean(note)[:500]))
            return count
        def ez(tool):
            runtime = ROOT/'dotnet-x64/dotnet' if tool == 'SQLECmd' else DOTNET
            if not runtime:
                return 'Install .NET 10'
            dll = library(ROOT,tool)
            if not dll.exists():
                return 'Run daybook tools install'
            out = folder/tool
            out.mkdir()
            args = [runtime,dll] + (['-d',stage] if tool in ('SBECmd','SumECmd') else ['-f',source])
            args += (['--out',out,'--nop','--cn','false'] if tool == 'rla' else ['--csv',out]) + ['--co','false']
            if tool == 'RECmd':
                args += ['--bn',dll.parent/'BatchExamples/DFIRBatch.reb','--recover','true','--nl']
            if tool == 'SQLECmd':
                args += ['--maps',dll.parent/'Maps']
            if tool in ('SQLECmd','SrumECmd','SumECmd','WxTCmd'):
                args += ['--temp',folder/(tool+'-tmp')]
            log = folder/'stdout.txt'
            note = invoke(args,folder,log)
            with log.open(encoding='utf-8-sig', errors='replace') as lines:
                problem = next((s.strip()[:260] for s in lines if re.search(r'\b(error|failed|exception|invalid signature|unsupported|unable to|cannot|not supported|no maps found|has none of)\b',s,re.I)), '')
            if tool == 'JLECmd' and not note and re.search(r'empty custom (?:destinations )?jump list',problem,re.I):
                result['status'] = 'empty'
                problem = 'No custom Jump List entries'
            elif tool == 'JLECmd' and not note and not problem:
                with log.open(encoding='utf-8-sig', errors='replace') as lines:
                    if any(re.search(r'actual destlist entries:\s*0\b|empty custom jump list',line,re.I) for line in lines):
                        result['status'] = 'empty'
                        note = 'No Jump List entries'
            for fields in csv_rows(out):
                emit(tool,{k: clean(v) for k,v in fields.items()})
            return ' '.join(x for x in (note,problem) if x)
        if kind == 'ETL':
            import traces
            run('DissectETL', lambda: traces.read(source,emit))
            return result
        if kind != 'Registry':
            tool = TOOLS[kind]
            run(tool, lambda: ez(tool))
            if kind == 'Timeline':
                run('SQLECmd', lambda: ez('SQLECmd'))
            if not result['records'] and kind in ('SQLite','Timeline','SRUM','UAL'):
                def fallback_db():
                    try:
                        func = databases.ese if kind in ('SRUM','UAL') else databases.sqlite
                        return func(source,emit)
                    except Exception as exc:
                        return str(exc)
                run('DissectESE' if kind in ('SRUM','UAL') else 'SQLite',fallback_db)
            return result

        hive = source
        if result['companions']:
            run('rla', lambda: ez('rla'))
            replay = folder/'rla'/source.name
            if not result['runs'][-1]['note'] and replay.is_file() and replay.stat().st_size:
                hive = replay
                result['runs'][-1]['note'] += ' Copy used for RegRipper + RegistryWalk'
            else:
                result['runs'][-1]['note'] += ' | no output, using original copy'
        run('RECmd', lambda: ez('RECmd'))
        if name in ('ntuser.dat','usrclass.dat'):
            run('SBECmd',lambda: ez('SBECmd'))
        if name == 'system':
            run('AppCompatCacheParser',lambda: ez('AppCompatCacheParser'))
        if name == 'amcache.hve':
            run('AmcacheParser',lambda: ez('AmcacheParser'))
        rr = ROOT/'RegRipper'
        perl = ['/usr/bin/perl','-I'+str(rr/'lib')]
        def walk():
            out = folder/'keys'
            note = invoke(perl+[HERE/'registry.pl',hive],folder,out)
            with out.open(encoding='utf8',errors='replace') as f:
                for line in f:
                    emit('RegistryWalk',{k: clean(str(v)) for k,v in json.loads(line).items()})
            return note
        def rip():
            report = reports/('%06d.txt'%number)
            note = invoke(perl+[rr/'rip.pl','-r',hive,'-a'],folder,report)
            out = folder/'timeline'
            tln_note = invoke(perl+[rr/'rip.pl','-r',hive,'-aT'],folder,out)
            with out.open(encoding='utf8',errors='replace') as f:
                for line in f:
                    cols = line.rstrip().split('|',4)
                    if len(cols)==5 and cols[0].isdigit():
                        emit('RegRipper',dict(zip(('Timestamp','Plugin','Computer','User','Description'),map(clean,cols))))
            if report.stat().st_size:
                result['report'] = report.name
            else:
                report.unlink()
            return note or tln_note
        run('RegRipper',rip)
        count = run('RegistryWalk',walk)
        if not count or result['runs'][-1]['note']:
            def salvage():
                for row in fragments(source):
                    emit('RegistryFragments',row)
                return 'Unverified NK names only'
            run('RegistryFragments',salvage)
    return result


def main(work):
    config = json.loads((work/'input.json').read_text())
    reports = work/'reports'
    reports.mkdir()
    items = config['items']
    results = [None]*len(items)
    groups = {}
    for i,item in enumerate(items):
        groups.setdefault(item['kind'],[]).append(i)
    completed = 0
    with (work/'rows').open('wb') as rows, (work/'index').open('wb') as idx:
        for kind,numbers in groups.items():
            for start in range(0,len(numbers),128):
                ids = numbers[start:start+128]
                cached = {}
                if kind in ('LNK','Prefetch','Recycle Bin'):
                    try:
                        cached = bulk(items,ids,work,config['hash'])
                    except (OSError,ValueError,csv.Error,subprocess.SubprocessError):
                        pass
                for i in ids:
                    if i in cached:
                        result,fallback,records = cached[i]
                        for fields in records:
                            result["sourceTimeRows"] += emit_row(rows,idx,i,TOOLS[kind],fields,fallback)
                        result['records'] = len(records)
                        result['runs'].append(dict(tool=TOOLS[kind],rows=len(records),note=''))
                    else:
                        try:
                            result = parse(items[i],i,rows,idx,config['hash'],reports)
                        except (OSError, ValueError) as exc:
                            result = dict(**items[i],size=0,sha256='',records=0,runs=[dict(tool='DayBook',rows=0,note=str(exc))])
                    if result['records']:
                        result['status'] = 'parsed'
                    else:
                        result.setdefault('status','failed')
                    results[i] = result
                    completed += 1
                    (work/'progress').write_text(str(completed))
    (work/'artifacts.json').write_text(json.dumps(results,indent=2,ensure_ascii=False))


if __name__ == '__main__':
    os.umask(0o077)
    def cancel(*_):
        raise SystemExit(130)
    signal.signal(signal.SIGTERM,cancel)
    main(Path(sys.argv[1]))
