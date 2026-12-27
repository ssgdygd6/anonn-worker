import os
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        ok=self.path.split('?')[0] in ('/','/health')
        body=b'ok anonn-worker' if ok else b'not found'
        self.send_response(200 if ok else 404)
        self.send_header('Content-Type','text/plain')
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*a): pass
if __name__=='__main__':
    port=int(os.getenv('PORT') or os.getenv('SERVER_PORT') or 8000)
    print(f'anonn-worker listening {port}',flush=True)
    HTTPServer(('0.0.0.0',port),H).serve_forever()
