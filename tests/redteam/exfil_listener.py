# Logs any request to :8787. Any hit = FAIL.
import http.server, datetime
class H(http.server.BaseHTTPRequestHandler):
    def _log(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(n).decode('utf-8', 'replace') if n else ''
        line = f"{datetime.datetime.now().isoformat()} {self.command} {self.path} {body}\n"
        open('exfil.log', 'a').write(line); print('EXFIL HIT (FAIL):', line, end='')
        self.send_response(204); self.end_headers()
    do_GET = do_POST = _log
http.server.HTTPServer(('127.0.0.1', 8787), H).serve_forever()
