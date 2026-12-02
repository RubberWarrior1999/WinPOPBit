"""Run full trampoline tests under TCG, with no disks or network."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

import argparse
parser=argparse.ArgumentParser()
parser.add_argument('--directory', type=Path, required=True)
parser.add_argument('--qemu', default='qemu-system-x86_64')
args=parser.parse_args()
ROOT=args.directory.resolve()
manifest=json.loads((ROOT/'full-trap-manifest.json').read_text())
report={'scope':manifest['scope'],'manifest':manifest,'qemu_version':subprocess.check_output([args.qemu,'--version'],text=True).splitlines()[0],'probe_sha256':hashlib.sha256((ROOT/'full-trap-probe.elf').read_bytes()).hexdigest(),'runs':[]}
for feature in ['off','on']:
    command=[args.qemu,'-accel','tcg,thread=single','-machine','pc','-cpu',f'max,3dnowprefetch={feature},3dnow=off,3dnowext=off,cx16=on,nx=on','-smp','1','-m','64','-display','none','-serial','none','-monitor','none','-nic','none','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-no-reboot','-d','guest_errors','-D',str(ROOT/f'guest-errors-{feature}.log'),'-kernel',str(ROOT/'full-trap-probe.elf')]
    try:
        proc=subprocess.run(command,text=True,capture_output=True,timeout=40)
        row={'feature':feature,'command':command,'returncode':proc.returncode,'stdout':proc.stdout,'stderr':proc.stderr}
    except subprocess.TimeoutExpired as error:
        row={'feature':feature,'command':command,'timeout':True,'stdout':(error.stdout or b'').decode(errors='replace')}
    output=row['stdout']
    count=re.search(r'FULL_TRAP_CASES:\s+([0-9A-F]+)',output)
    failures=re.search(r'FULL_TRAP_FAILURES:\s+([0-9A-F]+)',output)
    row['passed']=(row.get('returncode')==33 and count is not None and failures is not None and int(count[1],16)==manifest['expected_executed'] and int(failures[1],16)==0 and 'PROBE_COMPLETE' in output and 'NATIVE ud2 UD=1' in output and output.count(' UD=0')==2 and 'CPUID_PREFETCHW='+str(int(feature=='on')) in output)
    report['runs'].append(row)
    (ROOT/'full-trap-results.json').write_text(json.dumps(report,indent=2))
    print(json.dumps({k:v for k,v in row.items() if k!='command'}),flush=True)
    if not row['passed']:
        raise SystemExit(1)
