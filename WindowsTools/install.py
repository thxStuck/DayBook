import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path.home() / 'Library/Application Support/app.daybook.evtx/ArtifactTools/v2'
ETL_ROOT = ROOT.parent/'etl-3.14'
ETL_NAMES = ('dissect.etl','defusedxml')
MANIFEST = json.loads(Path(__file__).with_name('tools.json').read_text())
DOTNET = next((Path(p) for p in ('/opt/homebrew/bin/dotnet', '/usr/local/share/dotnet/dotnet',
                                  '/usr/local/bin/dotnet', str(Path.home()/'.dotnet/dotnet'))
               if os.access(p, os.X_OK)), None)


def library(root, tool):
    folder = root/tool
    if tool in ('RECmd', 'SQLECmd'):
        folder /= tool
    return folder/(tool+'.dll')


def download(name, info, tmp, cache):
    archive = Path(tmp)/name
    if cache:
        archive = cache/(name+('.tar.gz' if name in ('parse','x64') else '.zip'))
    else:
        subprocess.run(['/usr/bin/curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir',
                        '=https', '--max-time', '180', '--retry', '2', '-o', archive, info['url']], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != info['sha256']:
        raise ValueError('SHA-256 mismatch: '+name+'. Update the parser manifest.')
    return archive


def install(cache=None):
    ROOT.parent.mkdir(parents=True, exist_ok=True)
    if not ETL_ROOT.exists():
        with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
            target = Path(tmp)/'etl'
            for name in ETL_NAMES:
                archive = download(name, MANIFEST[name], tmp, cache)
                with zipfile.ZipFile(archive) as z:
                    z.extractall(target)
            target.rename(ETL_ROOT)
    if ROOT.exists():
        return
    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        target = Path(tmp)/'pack'
        rr = target/'RegRipper'
        rr.mkdir(parents=True)
        for name, info in MANIFEST.items():
            if name in ETL_NAMES:
                continue
            archive = download(name, info, tmp, cache)
            if name == 'x64':
                runtime = target/'dotnet-x64'
                runtime.mkdir()
                subprocess.run(['/usr/bin/tar', '-xzf', archive, '-C', runtime], check=True)
            elif name.startswith('dissect.'):
                with zipfile.ZipFile(archive) as z:
                    z.extractall(target/'python')
            elif name == 'parse':
                with tarfile.open(archive, 'r:gz') as tar:
                    for item in tar:
                        path = Path(item.name)
                        if item.isfile() and '..' not in path.parts and path.parts[1:2] == ('lib',):
                            dest = rr.joinpath(*path.parts[1:])
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            with tar.extractfile(item) as source, dest.open('wb') as out:
                                shutil.copyfileobj(source, out)
            elif name == 'rr-pin':
                with zipfile.ZipFile(archive) as z:
                    for item in z.namelist():
                        rel = item.partition('/')[2]
                        if not item.endswith('/') and (rel.startswith('plugins/') or rel in
                                ('rip.pl', 'license.md', 'license.txt', 'File.pm', 'Key.pm', 'Base.pm')):
                            dest = rr/rel
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(z.read(item))
            else:
                with zipfile.ZipFile(archive) as z:
                    z.extractall(target/name)
                if not library(target, name).is_file():
                    raise ValueError('Missing DLL: '+name)
        for module in ('File.pm', 'Key.pm', 'Base.pm'):
            folder = rr/'lib/Parse/Win32Registry'
            if module != 'Base.pm':
                folder /= 'WinNT'
            (rr/module).replace(folder/module)
        subprocess.run(['/usr/bin/perl', '-I'+str(rr/'lib'), rr/'rip.pl', '-l'],
                       stdout=subprocess.DEVNULL, check=True)
        target.rename(ROOT)


def status():
    runtimes = subprocess.check_output([DOTNET, '--list-runtimes'], text=True) if DOTNET else ''
    return dict(root=str(ROOT), sql_x64=(ROOT/'dotnet-x64/dotnet').is_file(),
                etl=(ETL_ROOT/'dissect/etl').is_dir() and (ETL_ROOT/'defusedxml').is_dir()
                    and (ROOT/'python/dissect/cstruct').is_dir() and sys.version_info >= (3,10),
                ese=(ROOT/'python/dissect/esedb').is_dir() and sys.version_info >= (3,10), dotnet10='Microsoft.NETCore.App 10.' in runtimes,
                RegRipper=(ROOT/'RegRipper/rip.pl').is_file(),
                tools={k: library(ROOT, k).is_file() for k in MANIFEST if k not in ('parse','rr-pin','x64','defusedxml') and not k.startswith('dissect.')})


if __name__ == '__main__':
    if sys.argv[1:] == ['install']:
        install()
    print(json.dumps(status()))
