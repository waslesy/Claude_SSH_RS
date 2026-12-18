# Fixed Linux sampling operation. No operator or model input is interpolated.
export LC_ALL=C
PATH=/usr/bin:/bin
snapshot() {
    awk 'FILENAME=="/proc/uptime" {print "time",$1}
         FILENAME=="/proc/stat" && $1=="cpu" && NF>=9 {
             printf "cpu %.0f %.0f\n", $2+$3+$4+$5+$6+$7+$8+$9, $5+$6
         }
         FILENAME=="/proc/net/dev" && $1 ~ /:$/ && $1!="lo:" && NF>=17 {rx+=$2; tx+=$10}
         END {if (FILENAME=="/proc/net/dev" && FNR>=2) printf "net %.0f %.0f\n",rx,tx}' /proc/uptime /proc/stat /proc/net/dev
}
snapshot
sleep 0.21
printf 'second\n'
snapshot
# Only report a model supplied by the guest kernel, never infer one from cache size.
awk '/^model name[[:space:]]*:/ {sub(/^[^:]*:[[:space:]]*/, ""); sub(/[[:space:]]+$/, ""); if (length) {print "cpu_model",substr($0,1,256); exit}}' /proc/cpuinfo
awk '/^MemTotal:/ {print "mem_total_kb",$2} /^MemAvailable:/ {print "mem_available_kb",$2}' /proc/meminfo
awk '{print "load_1",$1; print "load_5",$2; print "load_15",$3}' /proc/loadavg
df -k --output=size,avail / | awk 'NR==2 {print "disk_total_kb",$1; print "disk_available_kb",$2}'
awk '/^PRETTY_NAME=/ {sub(/^PRETTY_NAME=/, ""); sub(/^"/, ""); sub(/"$/, ""); print "os", $0; exit}' /etc/os-release
printf 'kernel %s\narch %s\nhostname %s\nsampled_at %s\n' "$(uname -r)" "$(uname -m)" "$(uname -n)" "$(date +%s)"
