r=$(uname -r)
{ echo "== uname"; uname -r; uname -v; echo "== sig"; cat /proc/version_signature 2>/dev/null
echo "== source"; dpkg-query -W -f '${source:Package} ${source:Version}\n' linux-modules-$r linux-image-$r 2>/dev/null
echo "== os"; cat /etc/os-release; echo "== loaded"; cut -d' ' -f1 /proc/modules
echo "== builtin"; cat /lib/modules/$r/modules.builtin; echo "== dep"; cut -d: -f1 /lib/modules/$r/modules.dep
echo "== python"; python3 --version; echo "== config"; cat /boot/config-$r /lib/modules/$r/config 2>/dev/null | grep = | sort -u; }
