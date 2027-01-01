#!/usr/bin/env python3
import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(os.environ.get('DAYBOOK_CLI', ROOT / 'daybook')).resolve()
PACK = ROOT / 'DayBookEvtxMacOS/Resources/Rules/rules.json'


def command(*args, fail=False):
    result = subprocess.run([CLI, *args], capture_output=True, text=True, timeout=60)
    assert bool(result.returncode) == fail, (args, result.returncode, result.stderr, result.stdout[:300])
    obj = json.loads(result.stdout)
    assert ('error' in obj) == fail, obj
    return obj


def check_case(folder):
    base = folder / 'uac'
    logs = base / '[root]/var/log'
    logs.mkdir(parents=True)
    (base / 'uac.log').write_text(
        '2001-10-01 12:00:00 +0000 INF Unix-like Artifacts Collector 3.4.0\n'
        '2001-10-01 12:00:00 +0000 INF Hostname: labhost\n'
        '2001-10-01 12:00:00 +0000 INF Time zone: Etc/UTC\n')
    source = logs / 'auth.log'
    source.write_text(
        '2001-09-27T01:00:00.000000+03:00 labhost sshd[5]: Invalid user test from 203.0.113.8 port 1\n'
        '2001-09-27T01:00:01.000000+03:00 labhost sshd[5]: Accepted password for alice from 203.0.113.8 port 2 ssh2\n')
    before = source.read_bytes()
    target = folder / 'test case.daybook'

    def run(*args, **kwargs):
        return command(*args, '--case', target, **kwargs)

    assert run('import', base)['summary']['events'] == 2
    run('import', base, fail=True)
    assert run('context')['platform'] == 'linux'
    assert run("search", "ALICE")["total"] == 1
    assert run("artifacts")["total"] == 0
    first = run('query', '--limit', '1')
    assert first['next_cursor'] == 1 and first['items'][0]['id'] == 0
    assert run('query', '--cursor', '1')['items'][0]['id'] == 1
    assert run('query', 'Action = auth_success', '--fields', 'Action')['items'] == [
        {'id': 1, 'data': {'Action': ['auth_success']}}]
    assert run('query', 'time >= "2001-09-26 22:00:01"', '--count')['total'] == 1
    assert run('query', 'Action exists | group by Action')['total'] == 2
    assert run('timeline', 'Action exists | sort time desc')['items'][0]['id'] == 1
    assert sum(run('histogram', '--bins', '8')['items']) == 2
    assert 'alice' in run('event', '1', '--raw')['text']
    assert 'alice' not in str(run('event', '1', '--mask'))
    assert 'error' in run('query', 'Action =', fail=True)
    for args in [('query', '--limit', '0'), ('query', '--cursor', '-1'), ('query', '--scope', 'current'),
                 ('event', 'selected'), ('event', '2'), ('event', '-1'), ('bookmark', 'add', '0'),
                 ('query', 'Action', '=', 'invalid_user'), ('export', folder/'forbidden.csv', '--write', '--limit', '1')]:
        run(*args, fail=True)
    assert not (folder/'forbidden.csv').exists()
    run('bookmark', 'add', '1', '--color', 'red', '--write')
    run('note', '1', '--note', 'check', '--write')
    assert run('bookmarks')['items'][0]['note'].endswith('[AI] check')
    run('bookmark', 'remove', '1', '--write')
    assert run('bookmarks')['total'] == 0
    for verb in ('hosts', 'users', 'ips', 'sessions', 'processes', 'sources', 'fields', 'system'):
        assert 'items' in run(verb)
    assert run('sigma', 'run', '--pack', PACK, '--write')['errors'] == 0
    assert run('detections', '--all', '--limit', '2')['run']
    for ext in ('jsonl', 'csv', 'xlsx'):
        dest = folder / ('events.' + ext)
        assert run('export', dest, 'Action = auth_success', '--write')['events'] == 1
        stored = dest.read_bytes()
        run('export', dest, '--write', fail=True)
        assert stored == dest.read_bytes()
        if ext == 'jsonl':
            assert 'alice' in str(json.loads(stored))
        elif ext == 'csv':
            assert len(list(csv.reader(stored.decode().splitlines()))) == 2
        else:
            with zipfile.ZipFile(dest) as z:
                assert z.testzip() is None
    assert before == source.read_bytes()


def check_mcp():
    messages = [('initialize', {'protocolVersion': '2000-11-25'}), ('notifications/initialized', {}),
                ('tools/list', {}), ('tools/call', {'name': 'daybook_help'}),
                ('tools/call', {'name': 'daybook_read', 'arguments': {'command': 'status', 'args': ['--case', 'no']}}),
                ('tools/call', {'name': 'daybook_read', 'arguments': {'command': 'bookmark', 'args': []}})]
    requests = []
    for n, (method, params) in enumerate(messages):
        message = {'jsonrpc': '2.0', 'method': method, 'params': params}
        if not method.startswith('notifications/'):
            message['id'] = n
        requests.append(json.dumps(message))
    data = subprocess.check_output([CLI,'mcp'],input='\n'.join(requests)+'\n',text=True,timeout=15)
    replies = [json.loads(x) for x in data.splitlines()]
    assert [r['id'] for r in replies] == [0,2,3,4,5]
    assert len(replies[1]['result']['tools']) == 3
    assert 'status' in replies[2]['result']['content'][0]['text']
    assert replies[3]['result']['isError'] and replies[4]['error']['code'] == -32602


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        check_case(Path(temp))
    check_mcp()
    print("DayBook agent checks passed")
