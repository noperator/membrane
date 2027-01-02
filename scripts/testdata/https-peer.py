"""Log every upstream request so a proxy-generated denial alone cannot hide delivery."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import subprocess
import sys


class Origin(BaseHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        print(self.client_address[0], self.connection.sni, self.headers["Host"],
              self.command, self.path, flush=True)

    def do_GET(self):
        body = b"fixture response\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


host, port = sys.argv[1:]
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=" + host, "-addext", "subjectAltName=DNS:" + host,
                "-keyout", "key.pem", "-out", "cert.pem"], check=True, stderr=subprocess.PIPE)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("cert.pem", "key.pem")
tls.set_servername_callback(lambda sock, name, ctx: setattr(sock, "sni", name))
with ThreadingHTTPServer(("", int(port)), Origin) as server:
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    Path("ready").touch()
    server.serve_forever()
