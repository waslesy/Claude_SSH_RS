import json, os, shutil, time
from pathlib import Path

def read(path):
    return Path(path).read_text()

def snap():
    cpu = list(map(int, read('/proc/stat').splitlines()[0].split()[1:9]))
    net = [list(map(int, s.split(':', 1)[1].split())) for s in read('/proc/net/dev').splitlines()[2:] if s.split(':')[0].strip() != 'lo']
    return sum(cpu), sum(cpu[3:5]), sum(s[0] for s in net), sum(s[8] for s in net)

first = snap()
start = time.monotonic()
time.sleep(.21)
last = snap()
span = time.monotonic() - start
mem = dict(s.split(':', 1) for s in read('/proc/meminfo').splitlines())
disk = shutil.disk_usage('/')
load = os.getloadavg()
uname = os.uname()
pretty = next((s.partition('=')[2].strip('"') for s in read('/etc/os-release').splitlines() if s.startswith('PRETTY_NAME=')), uname.sysname)
u = dict(load_1=load[0], load_5=load[1], load_15=load[2], mem_total_kb=int(mem['MemTotal'].split()[0]), mem_available_kb=int(mem['MemAvailable'].split()[0]), disk_total_kb=disk.total//1024, disk_available_kb=disk.free//1024, sampled_at=int(time.time()))
if last[0] > first[0] and last[1] >= first[1] and last[1]-first[1] <= last[0]-first[0]:
    u['cpu_percent'] = 100*(1-(last[1]-first[1])/(last[0]-first[0]))
for i, k in [(2,'net_rx_bps'), (3,'net_tx_bps')]:
    if last[i] >= first[i]:
        u[k] = round((last[i]-first[i])/span)
print(json.dumps(dict(system=dict(os=pretty, kernel=uname.release, arch=uname.machine, hostname=uname.nodename, uptime_s=int(float(read('/proc/uptime').split()[0]))), usage=u)))
