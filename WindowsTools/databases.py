import datetime
import sqlite3
import struct
import sys
from install import ROOT


def render(v):
    if isinstance(v, bytes):
        return v.hex()
    if v is None:
        return ''
    return str(v).replace('\x00', '\\0')


def record(table, values):
    row = {'ArtifactTable':table}
    for name,value in values.items():
        key = 'Column.'+name if name.startswith(('@','Artifact')) else name
        row[key] = render(value)
    return row


def sqlite(path, emit):
    db = sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)
    errors = []
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        db.text_factory = lambda b: b.decode('utf-8','replace')
        tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND rootpage > 0 ORDER BY name")
        for (table,) in tables:
            if table.startswith('sqlite_'):
                continue
            try:
                rows = db.execute('SELECT * FROM "'+table.replace('"','""')+'"')
                fields = [col[0] for col in rows.description]
                for values in rows:
                    emit('SQLite',record(table,dict(zip(fields,values))))
            except sqlite3.Error as e:
                errors.append(f'{table}: {e}')
    finally:
        db.close()
    return ' | '.join(errors)


def ese(path, emit):
    sys.path.insert(0, str(ROOT/'python'))
    from dissect.esedb import EseDB
    issues = []
    with path.open('rb') as f:
        db = EseDB(f)
        tables = sorted(db.tables(), key=lambda t: t.name != 'SruDbIdMapTable')
        apps = {}
        for table in tables:
            if table.name.startswith('MSys'):
                continue
            try:
                for item in table.records():
                    incomplete = []
                    try:
                        values = item.as_dict()
                    except Exception:
                        values = {}
                        for column in table.columns:
                            try:
                                values[column.name] = item.get(column.name)
                            except Exception:
                                incomplete.append(column.name)
                                try:
                                    values['Raw.'+column.name] = item.get(column.name, raw=True)
                                except Exception:
                                    pass
                        if not values:
                            raise
                    row = record(table.name, values)
                    if incomplete:
                        row['ArtifactIncompleteColumns'] = ', '.join(incomplete)
                        note = table.name+' has undecoded columns'
                        if note not in issues:
                            issues.append(note)
                    if table.name == 'SruDbIdMapTable' and values.get('IdType') in (0,2) and isinstance(values.get('IdBlob'),bytes) and 'IdIndex' in values:
                        name = values['IdBlob'].decode('utf-16le','replace').rstrip('\0')
                        apps[values['IdIndex']] = row['ApplicationPath'] = name
                    if values.get('AppId') in apps:
                        row['ApplicationPath'] = apps[values['AppId']]
                    if 'TimeStamp' in values and isinstance(values['TimeStamp'], int):
                        days, = struct.unpack('<d',struct.pack('<q',values['TimeStamp']))
                        if 0 < days < 2958465:
                            dt = datetime.datetime(1899,12,30)+datetime.timedelta(days=days)
                            row['SrumTimeUTC'] = dt.isoformat()
                    emit('DissectESE',row)
            except Exception as exc:
                issues.append(f'{table.name}: {exc}')
    return ' | '.join(issues)
