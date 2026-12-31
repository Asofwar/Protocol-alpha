#!/bin/sh
# A download that breaks off in the middle is fetched again. Loopback only:
# a stand-in for curl sends the pinned address to a local server.
set -eu
umask 077
root=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$root"' EXIT
mkdir -p "$root/sdk/bin" "$root/path"
echo tool >"$root/sdk/bin/tool"
tar --zstd -cf "$root/body" -C "$root" sdk
cat >"$root/server.py" <<'PY'
import http.server, pathlib, sys
root = pathlib.Path(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(root / "requests", "a") as log:
            print(self.path, file=log)
        body = (root / "body").read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        first = len((root / "requests").read_text().splitlines()) == 1
        self.wfile.write(body[: len(body) // 2] if first else body)
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
(root / "port.new").write_text(str(server.server_port))
(root / "port.new").rename(root / "port")
server.serve_forever()
PY
python3 "$root/server.py" "$root" &
server=$!
n=0
until [ -s "$root/port" ]; do
    n=$((n + 1))
    [ "$n" -le 100 ]
    sleep 0.1
done
curl=$(command -v curl)
cat >"$root/path/curl" <<EOF
#!/bin/sh
for arg do
    shift
    case "\$arg" in
        =https) arg==http ;;
        https://downloads.openwrt.org/*) arg=http://127.0.0.1:$(cat "$root/port")/\${arg#https://*/} ;;
    esac
    set -- "\$@" "\$arg"
done
exec "$curl" --noproxy '*' "\$@"
EOF
chmod 700 "$root/path/curl"
unset ALPHA_ROUTER_CACHE
sha=$(sha256sum "$root/body")
file=releases/1/targets/x/y/sdk.tar.zst
PATH="$root/path:$PATH" sh scripts/routers/unpack.sh "${file#releases/}" "${sha%% *}" "$root/out" \
    >"$root/log" 2>&1 || { cat "$root/log" >&2; exit 1; }
test "$(cat "$root/out/bin/tool")" = tool
test ! -e "$root/out/archive.tar.zst"
printf '/%s\n/%s\n' "$file" "$file" | cmp - "$root/requests"
echo 'Interrupted download is repeated OK'
