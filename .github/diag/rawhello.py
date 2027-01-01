# Sends a real TLS ClientHello to host:443 over a plain socket and prints the
# first bytes that come back. A TLS server answers with a handshake or alert
# record. Anything else is what a TLS client reports as "wrong version number".
import socket
import ssl
import sys

host = sys.argv[1]
ctx = ssl.create_default_context()
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(incoming, outgoing, server_hostname=host)
try:
    obj.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = outgoing.read()

s = socket.create_connection((host, 443), timeout=10)
peer, local = s.getpeername(), s.getsockname()
s.sendall(hello)
data = b""
try:
    while len(data) < 5:
        chunk = s.recv(64)
        if not chunk:
            break
        data += chunk
except OSError as e:
    print(f"recv-error {e!r} peer={peer} local={local}")
    sys.exit(2)
finally:
    s.close()

ok = len(data) >= 2 and data[0] in (0x14, 0x15, 0x16, 0x17) and data[1] == 3
print(f"{'tls' if ok else 'NONTLS'} peer={peer} local={local} hello={len(hello)} first={data[:48]!r}")
sys.exit(0 if ok else 1)
