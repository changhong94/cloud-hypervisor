#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import sys,json,socket,http.client,time,subprocess,select,os,hashlib
from pathlib import Path
binary,kernel,initramfs,directory=sys.argv[1:];out=Path(directory);out.mkdir(parents=True,exist_ok=True)
def api(path,ep,body=None,method='PUT',expected=204):
 c=http.client.HTTPConnection('localhost',timeout=20);c.sock=socket.socket(socket.AF_UNIX);c.sock.settimeout(20);c.sock.connect(str(path));c.request(method,'/api/v1/'+ep,json.dumps(body) if body is not None else None);r=c.getresponse();data=r.read();c.close();assert r.status==expected,(ep,r.status,data);return json.loads(data) if data else None
procs=[];serials=[]
def launch(name):
 a=out/(name+'.api');log=(out/(name+'.log')).open('w');p=subprocess.Popen([binary,'--api-socket',str(a),'--enable-fork'],stdout=log,stderr=log);procs.append(p)
 for _ in range(400):
  if a.exists():return a
  assert p.poll() is None
  time.sleep(.05)
 raise AssertionError('api timeout')
def serial(path):
 s=socket.socket(socket.AF_UNIX);s.connect(str(path));serials.append(s);return s
def wait(s,text):
 data=b'';deadline=time.monotonic()+30
 while text not in data and time.monotonic()<deadline:
  if select.select([s],[],[],.2)[0]:
   x=s.recv(65536);assert x;data+=x
 assert text in data,data[-2000:]
 return data.decode(errors='replace')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
try:
 disk=out/'disk.raw';disk.write_bytes(b'fork-device-state'+bytes(1024*1024-17));ss=out/'seed.serial'
 cfg={'cpus':{'boot_vcpus':2,'max_vcpus':2},'memory':{'size':256*1024*1024,'shared':False,'thp':False},'payload':{'kernel':kernel,'initramfs':initramfs,'cmdline':'console=ttyS0 panic=-1 rdinit=/init'},'disks':[{'path':str(disk),'readonly':True,'image_type':'Raw'}],'serial':{'mode':'Socket','socket':str(ss)},'console':{'mode':'Off'}}
 seed=launch('seed');api(seed,'vm.create',cfg);s=serial(ss);api(seed,'vm.boot');wait(s,b'FORK_READY');api(seed,'vm.pause');snap=out/'snapshot';snap.mkdir();api(seed,'vm.snapshot',{'destination_url':'file://'+str(snap)});api(seed,'vmm.shutdown',expected=200);procs[0].wait(timeout=15)
 initial={p.name:digest(p) for p in snap.iterdir() if p.is_file()};apis=[];streams=[]
 for i in (0,1):
  # Only change transport identity; both restorations share immutable RAM carrier.
  config=json.loads((snap/'config.json').read_text());config['serial']['socket']=str(out/f'r{i}.serial');(snap/'config.json').write_text(json.dumps(config))
  a=launch(f'r{i}');api(a,'vmm.prepare',cfg);api(a,'vm.restore',{'source_url':'file://'+str(snap),'memory_restore_mode':'CopyOnWrite'});q=serial(out/f'r{i}.serial');api(a,'vm.resume');q.sendall(f'{20+i*10}\n'.encode());wait(q,f'FORK_RESULT initial=10 value={20+i*10}'.encode());apis.append(a);streams.append(q)
 assert all(digest(snap/k)==v for k,v in initial.items() if k!='config.json')
 api(apis[0],'vmm.shutdown',expected=200);procs[1].wait(timeout=15);wait(streams[1],b'FORK_ALIVE value=30');api(apis[1],'vmm.shutdown',expected=200);procs[2].wait(timeout=15)
 result={'cold_boot':True,'persistent_snapshot_restore_twice':True,'prepared_kvm_restore':True,'ram_cow_isolation':True,'unchanged_snapshot_payloads':True,'independent_destroy':True};(out/'results.json').write_text(json.dumps(result,indent=2));print(result)
finally:
 for s in serials:s.close()
 for p in procs:
  if p.poll() is None:p.kill()
  p.wait()
