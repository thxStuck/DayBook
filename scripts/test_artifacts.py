#!/usr/bin/env python3
from pathlib import Path
import hashlib
import json
import sqlite3
import struct
import subprocess
import tempfile

CLI = Path(__file__).resolve().parents[1]/'daybook'


def call(*args, fail=False):
    p = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=90)
    assert bool(p.returncode) == fail, (args,p.stdout,p.stderr)
    return json.loads(p.stdout)


def digests(path):
    return {p:hashlib.sha256(p.read_bytes()).hexdigest() for p in path.rglob('*') if p.is_file()}


with tempfile.TemporaryDirectory() as temp:
    folder = Path(temp)
    src = folder/'Input with spaces'
    case = folder/'result.daybook'
    src.mkdir()
    status = call('tools')
    assert status['etl'] and status['ese'] and status['RegRipper'] and status['dotnet10'] and all(status['tools'].values())
    name = r'C:\Users\analyst\DemoAgent.exe'
    utf = name.encode('utf-16le')
    data = struct.pack('<QQQI',2,100,133700000000000000,len(name)+1)+utf+b'\0\0'
    for sub in ('one','two'):
        (src/sub).mkdir()
        (src/sub/('$IABCDEF.exe' if sub=='one' else '$IABCDEF.lnk')).write_bytes(data)
    (src/'RecentFileCache.bcf').write_bytes(struct.pack('<I16xI',0xffeefffe,len(name))+utf+b'\0\0')
    header = bytearray(76)
    header[:20] = bytes.fromhex('4c0000000114020000000000c000000000000046')
    struct.pack_into('<I',header,20,0x88)
    (src/'test.lnk').write_bytes(header+struct.pack('<H',len(name))+utf+bytes(4))
    (src/'empty.lnk').touch()
    (src/'bad.etl').write_bytes(bytes(72))
    trace = bytearray(4096)
    stamp = 133700000000000000
    struct.pack_into('<I',trace,0,len(trace))
    struct.pack_into('<HHH',trace,72,2,0xc002,320)
    struct.pack_into('<Q',trace,88,stamp)
    log = 104
    struct.pack_into('<I',trace,log,len(trace))
    struct.pack_into('<Q',trace,log+16,stamp+10000000)
    struct.pack_into('<I',trace,log+36,1)
    struct.pack_into('<I',trace,log+44,8)
    struct.pack_into('<I',trace,log+52,2000)
    struct.pack_into('<QQI',trace,log+256,10000000,stamp,2)
    event = 392
    payload = 'TraceExample.exe'.encode('utf-16le')
    struct.pack_into('<HH',trace,event,80+len(payload),0xc013)
    struct.pack_into('<IIQ',trace,event+8,20,40,stamp+10000000)
    trace[event+24:event+40] = bytes(range(16))
    struct.pack_into('<H',trace,event+40,123)
    trace[event+80:event+80+len(payload)] = payload
    struct.pack_into('<I',trace,48,event+80+len(payload))
    (src/'sample.etl').write_bytes(trace)
    (src/'bad.pf').write_bytes(bytes(512))
    (src/'skip.lnk').symlink_to(src/'test.lnk')
    broken = bytearray(8192)
    key = b'Fragment-Test'
    struct.pack_into('<i2sH',broken,4128,-96,b'nk',32)
    struct.pack_into('<H',broken,4204,len(key))
    broken[4208:4208+len(key)] = key
    (src/'NTUSER.DAT').write_bytes(broken)
    db = sqlite3.connect(src/'History')
    db.execute('create table entries (title text)')
    db.executemany('insert into entries values(?)',[(s,) for s in ['Привет_%?', 'Привет22?', '" | limit 0',name]])
    db.execute('create table moz_historyvisits (visit_date integer)')
    db.execute('insert into moz_historyvisits values (1609459200000000)')
    db.commit()
    db.close()
    before = digests(src)
    out = call('import',src,'--case',case)['summary']
    assert out['files']==10 and out['events']==11 and len(out['failedFiles'])==2, out
    assert digests(src)==before

    def run(*args, **kw):
        return call(*args,'--case',case,**kw)

    assert run('artifacts')['total']==10
    assert out['emptyArtifacts']==1 and out['carvedParseErrors']==0
    assert run('query','flag = timeFromFile')['total']==out['sourceTimeRows']>0
    assert run('query','ArtifactTimeBasis contains "visit_date"')['total']==1
    assert run('query','ArtifactType = ETL and EventID = 123')['total']==1
    assert run('search','TraceExample.exe')['total']==1
    assert run('search','03020100-0504-0706-0809-0a0b0c0d0e0f')['total']==1
    assert run('query','ArtifactType exists')['total']==11
    assert run('query','ArtifactTool = RegistryFragments')['total']==1
    assert run('search','demoAGENT.Exe')['total']==5
    assert run('search',name)['total']==5
    assert run('search','привет_%?')['total']==1
    assert run('search','" | limit 0')['total']==1
    assert run('search','Demo*.exe')['total']==0
    assert run('search','DemoAgent','--limit','2')['next_cursor']==2
    assert 'DemoAgent' not in str(run('search','DemoAgent','--mask'))
    event = run('search','Fragment-Test')['items'][0]
    assert 'Unverified' in run('event',str(event['id']),'--raw')['text']
    run('artifacts','--source','-1','--raw',fail=True)
    call('import',src,'--case',folder/'empty.daybook','--evtx-only',fail=True)
    assert not (folder/'empty.daybook').exists()
    assert digests(src)==before
    print('Windows artifacts and global search OK')
