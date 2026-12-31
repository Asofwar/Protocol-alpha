#!/bin/sh
# Called by panel.sh inside its disposable network and private working directory.
set -eu
base=$1
post() {
    status=$(curl -q -s --noproxy '*' --max-time 20 -o result -w '%{http_code}' \
        -H @auth -H 'Content-Type: application/json' -H "Origin: $base" \
        --data-binary @- "$base/api/change")
    if [ "$status" != "$1" ]; then
        echo "Expected $1, got $status" >&2
        exit 1
    fi
}
state() { curl -q -sf --noproxy '*' -H @auth "$base/api/status" >state; }
change() {
    jq -nc --arg id "$id" --argjson slot "$slot" --argjson action "$1" \
        '{slot:$slot,id:$id,action:$action}' | post "${2:-200}"
}
test "$(curl -q -s --noproxy '*' -H @auth -H 'Content-Type: application/json' \
    -d '{}' -o result -w '%{http_code}' "$base/api/change")" = 403
printf '%s' '{"slot":1,"action":{"kind":"remove"}}' | post 400
head -c 160000 /dev/zero | post 413
state
jq -e '(.ndmc|type)=="boolean" and .links[1].present and (.links[0].present|not)' state >/dev/null
printf '%s' '{"slot":5,"action":{"kind":"server","name":"Collision","address":"192.168.90.2/25","endpoint":"192.0.2.1:29000"}}' | post 409
jq -e '.error=="overlap"' result >/dev/null
test ! -e store/slot-5
ip addr add 10.71.1.2/32 dev lo
slot=0
id=$(jq -er '.links[0].id' state)
change '{"kind":"check_exit","family":"v4","url":"https://example.invalid"}' 400
change '{"kind":"check_exit","family":"v4"}' 409
jq -e '.error=="exit_unavailable"' result >/dev/null
slot=1
change '{"kind":"check_exit","family":"v6"}' 409
jq -e '.error=="stale"' result >/dev/null
slot=0
change '{"kind":"set","enabled":true}' 409
jq -e '.error=="overlap"' result >/dev/null
state
jq -e '.links[0].enabled==false' state >/dev/null
ip addr del 10.71.1.2/32 dev lo
slot=1
id=$(jq -r '.links[1].id' state)
change '{"kind":"check_exit","family":"v6"}' 409
jq -e '.error=="exit_unavailable"' result >/dev/null
change '{"kind":"remove"}' 409
change '{"kind":"register"}' 409
change '{"kind":"plan","policy":true}' 409
change '{"kind":"plan","policy":false}'
jq -e '.commands|index("interface OpkgTun1 up")!=null' result >/dev/null
if grep -Eq 'private|public_key|global auto|route default' result; then exit 1; fi
server_index=$(cat /sys/class/net/opkgtun1/ifindex)
check_live() {
    if [ "$(cat /sys/class/net/opkgtun1/ifindex)" != "$server_index" ]; then
        echo "Editing clients restarted the active server" >&2
        exit 1
    fi
}
change '{"kind":"issue","name":"Tablet"}'
check_live
jq -jer '.profile' result >tablet
if [ -n "${QR_TOOL:-}" ]; then
    jq -e '.size>=21 and .size<=177 and (.qr|length)>0' result >/dev/null
    if [ -n "${QR_DECODER:-}" ]; then
        "$QR_DECODER" result >decoded
        cmp decoded tablet
    fi
elif [ ! -x /opt/bin/qrencode ]; then
    jq -e '.size==0 and .qr==null' result >/dev/null
fi
if grep -qFf store/admin.key result; then exit 1; fi
jq -nc --rawfile profile tablet '{slot:2,action:{kind:"import",name:"Tablet",profile:$profile}}' | post 200
state
peer=$(jq -er '.links[1].peers[1].id' state)
change "{\"kind\":\"revoke\",\"peer\":\"$peer\"}"
check_live
change "{\"kind\":\"revoke\",\"peer\":\"$peer\"}" 409
state
jq -e '(.links[1].peers|length)==1 and (.links[1].stats.sessions|length)==1' state >/dev/null
slot=2
id=$(jq -er '.links[2].id' state)
change '{"kind":"plan","policy":true}'
jq -e '.commands[-1]=="ip route default OpkgTun2"' result >/dev/null
if ip route show default | grep -q opkgtun2; then exit 1; fi
change '{"kind":"rename","name":"Мой планшет"}'
change '{"kind":"set","enabled":true}'
ip addr show opkgtun2 | grep -Fq 10.71.1.3/32
change '{"kind":"set","enabled":false}'
change '{"kind":"remove"}'
test ! -e store/slot-2
printf '%s' '{"slot":2,"action":{"kind":"server","name":"Lab","address":"10.80.0.1/24","endpoint":"192.0.2.1:29100"}}' | post 200
change '{"kind":"remove"}' 409
state
jq -e '.links[2].name=="Lab" and .links[2].enabled==false' state >/dev/null
id=$(jq -er '.links[2].id' state)
change '{"kind":"https","endpoint":"router.test:28443","private_ca":true}' 409
mkdir -m 700 store/tls-2
cp tls.key store/tls-2/
cp cert.pem store/tls-2/fullchain.pem
openssl x509 -in cert.pem -outform DER -out store/tls-2/ca.der
change '{"kind":"https","endpoint":"router.test:28443","private_ca":true}'
state
jq -e '.links[2].custom_ca==true and .links[2].https=="router.test:28443"' state >/dev/null
if grep -E 'private|public_key|https_path|https_ca|psk' state >/dev/null || grep -qFf store/tls-2/tls.key state; then exit 1; fi
change '{"kind":"issue","name":"Guest","transport":"auto"}'
jq -er '.profile' result | grep -q '^https_ca_der ='
change '{"kind":"https","endpoint":null,"private_ca":false}'
change '{"kind":"issue","name":"Phone","transport":"https"}' 409
if grep -qE 'private_key|public_key|https_path' state log; then exit 1; fi
echo "Keenetic: authenticated changes, active server, stale tabs and request limits OK"
