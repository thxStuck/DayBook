import re
import sys
from uuid import UUID
from install import ROOT, ETL_ROOT

sys.path[:0] = [str(ETL_ROOT),str(ROOT/'python')]
MAX_BUFFER = 16 * 1024 * 1024


def strings(payload):
    found = {}
    for pattern, codec in ((rb'(?:[\x20-\x7e]\x00){4,}', 'utf-16le'), (rb'[\x20-\x7e]{4,}', 'ascii')):
        for m in re.finditer(pattern, payload):
            found[m[0].decode(codec)] = None
    return ' | '.join(found)


def fields(trace, h, offset, position):
    raw = h.header
    row = dict(TraceHeader=type(h).__name__, TraceBufferOffset=str(offset),
               TraceRecordOffset=str(position))
    if trace.logfile_header.timestamp_scale > 0:
        row['TraceFileTime'] = str(trace.get_filetime_for_event(h.time_delta))
    for key in ('Id','Version','Level','Task','OpCode','Keywords','ProcessId','ThreadId','Group','Flags'):
        if hasattr(raw,key):
            row['Trace'+key] = str(getattr(raw,key))
    if hasattr(raw,'ProviderId'):
        row['TraceProvider'] = str(UUID(bytes_le=bytes(raw.ProviderId)))
    if hasattr(raw,'ActivityId'):
        row['TraceActivity'] = str(UUID(bytes_le=bytes(raw.ActivityId)))
    payload = bytes(h.payload)
    if payload:
        row['TracePayloadHex'] = payload.hex()
        text = strings(payload)
        if text:
            row['TraceStringsUnverified'] = text
    return row


def read(path, emit):
    try:
        from dissect.etl import ETL
        from dissect.etl.etl import Buffer, NoMoreEventsError
    except ImportError:
        return 'ETL parser unavailable. Install Python 3.10+ and run daybook tools install.'
    size = path.stat().st_size
    with path.open('rb') as f:
        if size < 80 or not 80 <= int.from_bytes(f.read(4),'little') <= min(size,MAX_BUFFER):
            return 'Incomplete or invalid ETL buffer header'
        f.seek(0)
        try:
            trace = ETL(f)
        except Exception as exc:
            return 'Invalid ETL header: '+type(exc).__name__
        written = trace.logfile_header.buffers_written
        offset = damaged = skipped = count = 0
        while offset < size and (not written or count < written):
            try:
                buf = Buffer(trace,offset)
                length = buf.size
                if not 80 <= length <= min(MAX_BUFFER,size-offset):
                    damaged += 1
                    break
            except Exception:
                damaged += 1
                break
            try:
                data = buf.data
                pos = 0
                while pos < len(data):
                    rec = buf.read_record(pos)
                    if not 0 < rec.size <= len(data)-pos or rec.aligned_size <= 0:
                        raise ValueError('Invalid event length')
                    h = rec.header
                    if offset or pos:
                        try:
                            row = fields(trace,h,offset,pos)
                        except Exception:
                            skipped += 1
                        else:
                            emit('DissectETL',row)
                    pos += rec.aligned_size
            except NoMoreEventsError:
                pass
            except (OSError, MemoryError):
                raise
            except Exception:
                damaged += 1
            offset += length
            count += 1
        if damaged or skipped or count < written:
            return f'ETL buffers {count}/{written}, damaged {damaged}, skipped records {skipped}'
        return ''
