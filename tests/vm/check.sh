# Runs inside the guest: the check as a normal user, without root.
set -u
python3 check.py --collect > facts.json; echo "=== facts $(wc -c < facts.json) bytes, $(python3 -c 'import json;f=json.load(open("facts.json"));print(len(f["config"]),"options",len(f["loaded"]),"loaded",len(f["on_disk"]),"on disk",len(f["drivers"]),"drivers, in use",sum(f["drivers"].values()))')"
/usr/bin/env time -f '=== %es %MKB' python3 check.py --feed feed/v1 --top 12 2>&1 || python3 check.py --feed feed/v1 --top 12; echo "=== exit $?"
python3 check.py --feed feed/v1 --prometheus; python3 check.py --feed feed/v1 --fail-on severe > /dev/null 2>&1; echo "=== fail-on severe: $?"
