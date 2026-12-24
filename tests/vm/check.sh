# Runs inside the guest: the check as a normal user, without root.
set -u
python3 check.py --collect > facts.json; echo "=== facts $(wc -c < facts.json) bytes, $(python3 -c 'import json;f=json.load(open("facts.json"));print(len(f["config"]),"options",len(f["loaded"]),"loaded",len(f["on_disk"]),"on disk",len(f["drivers"]),"drivers, in use",sum(f["drivers"].values()))')"
python3 check.py --feed feed/v1 --top 12; echo "=== exit $?"
python3 check.py --feed feed/v1 --prometheus; python3 check.py --feed feed/v1 --fail-on severe > /dev/null 2>&1; echo "=== fail-on severe: $?"
echo "=== facts.json.gz.b64"; gzip -9c facts.json | base64 -w0; echo
