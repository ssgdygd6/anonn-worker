import os
from http.server import HTTPServer
from main import H
if __name__=='__main__':
    port=int(os.getenv('PORT') or 8080)
    HTTPServer(('0.0.0.0',port),H).serve_forever()
