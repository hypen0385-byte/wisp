"""Local single-instance registration protocol (Linux-only AF_UNIX).

Same effective UID verified on both ends; bounded JSON messages; no launch,
no command execution, no environment changes. The GUI thread owns the library.
Abstract sockets disappear when closed and need no filesystem cleanup.
"""
import errno
import hashlib
import json
import os
import pathlib
import queue
import socket
import struct
import threading
import time

MAX_MESSAGE=1024*1024
MAX_PATHS=100
MAX_PATH_BYTES=4096
CREDENTIALS=struct.Struct("iII")

def endpoint(data):
    canonical=os.fsencode(pathlib.Path(data).resolve())
    key=hashlib.sha256(canonical).hexdigest()[:40]
    return b"\0wisp5-import-"+str(os.geteuid()).encode()+b"-"+key.encode()

def peer_uid(sock):
    return CREDENTIALS.unpack(sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,CREDENTIALS.size))[1]

def check_peer(sock):
    if peer_uid(sock)!=os.geteuid():raise PermissionError("다른 사용자 연결 거부")

def _exact(sock,n,deadline):
    output=bytearray()
    while len(output)<n:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError("메시지 수신 시간 초과")
        sock.settimeout(remaining)
        chunk=sock.recv(min(65536,n-len(output)))
        if not chunk:raise ValueError("불완전한 로컬 메시지")
        output.extend(chunk)
    return bytes(output)
def receive(sock,timeout=2.0):
    deadline=time.monotonic()+timeout
    length=struct.unpack("!I",_exact(sock,4,deadline))[0]
    if not 0<length<=MAX_MESSAGE:raise ValueError("로컬 메시지 크기 제한")
    return json.loads(_exact(sock,length,deadline).decode("utf-8"))
def send(sock,payload,timeout=2.0):
    raw=json.dumps(payload,ensure_ascii=True,separators=(",",":")).encode("ascii")
    if not 0<len(raw)<=MAX_MESSAGE:raise ValueError("로컬 메시지 크기 제한")
    sock.settimeout(timeout);sock.sendall(struct.pack("!I",len(raw))+raw)
def validate_request(req):
    if not isinstance(req,dict) or set(req)!={"version","paths","focus"} or type(req["version"]) is not int or req["version"]!=1 or type(req["focus"]) is not bool:
        raise ValueError("지원하지 않는 등록 요청")
    files=req["paths"]
    if not isinstance(files,list) or len(files)>MAX_PATHS:raise ValueError("최대 100개 파일만 등록할 수 있습니다.")
    for p in files:
        if not isinstance(p,str) or not os.path.isabs(p) or "\x00" in p or len(os.fsencode(p))>MAX_PATH_BYTES:
            raise ValueError("등록 파일 경로가 올바르지 않습니다.")
    return files,req["focus"]
def validate_response(result):
    if not isinstance(result,dict):raise ValueError("기존 Wisp 창의 응답 형식이 잘못됐습니다.")
    if set(result)=={"error"} and isinstance(result["error"],str):raise ValueError(result["error"])
    if set(result)!={"added","existing","errors"} or any(type(result[k]) is not int or not 0<=result[k]<=MAX_PATHS for k in ("added","existing")):
        raise ValueError("기존 Wisp 창의 응답 형식이 잘못됐습니다.")
    if not isinstance(result["errors"],list) or len(result["errors"])>MAX_PATHS or any(not isinstance(x,dict) or set(x)!={"file","error"} or not all(isinstance(v,str) for v in x.values()) for x in result["errors"]):
        raise ValueError("기존 Wisp 창의 오류 목록 형식이 잘못됐습니다.")
    return result

class Request:
    def __init__(self,paths,focus):
        self.paths=paths;self.focus=focus
        self.deadline=time.monotonic()+5
        self.reply=queue.Queue(maxsize=1);self.cancelled=threading.Event()
    def valid(self):return not self.cancelled.is_set() and time.monotonic()<self.deadline
    def answer(self,value):
        try:self.reply.put_nowait(value)
        except queue.Full:pass

class ImportServer:
    """One bounded local request at a time; no Tk calls in the I/O worker."""
    def __init__(self,data,event_queue):
        self.events=event_queue;self.closed=threading.Event()
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            self.sock.bind(endpoint(data));self.sock.listen(4);self.sock.settimeout(.6)
        except BaseException:
            self.sock.close();raise
        self.worker=threading.Thread(target=self._serve,name="Wisp local registration",daemon=True)
        self.worker.start()
    def _serve(self):
        while not self.closed.is_set():
            try:conn,_=self.sock.accept()
            except socket.timeout:continue
            except OSError:return
            with conn:
                req=None
                try:
                    check_peer(conn)
                    paths,focus=validate_request(receive(conn))
                    req=Request(paths,focus)
                    self.events.put(("local_import",req))
                    while req.valid() and not self.closed.is_set():
                        try:
                            reply=req.reply.get(timeout=.15);break
                        except queue.Empty:continue
                    else:reply={"error":"기존 Wisp 창에서 등록 요청 처리 시간을 초과했습니다. 목록에서 결과를 확인하세요."}
                    send(conn,reply)
                except (PermissionError,OSError,TimeoutError,ValueError,TypeError,UnicodeError,RecursionError,struct.error):
                    try:send(conn,{"error":"등록 요청이 거부되었거나 연결이 끊겼습니다."},timeout=.3)
                    except (OSError,ValueError):pass
                finally:
                    if req:req.cancelled.set()
    def close(self):
        self.closed.set()
        self.sock.close()
        self.worker.join(timeout=1)

def forward(data,paths,focus):
    """Contact existing same-user GUI, return its observed registration result."""
    request={"version":1,"paths":[os.path.abspath(os.fspath(p)) for p in paths],"focus":bool(focus)}
    validate_request(request)
    deadline=time.monotonic()+2
    # Startup race: retry connection only, never repeat a sent request.
    while True:
        conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            conn.settimeout(.4);conn.connect(endpoint(data));break
        except OSError as exc:
            conn.close()
            if exc.errno not in (errno.ECONNREFUSED,errno.ENOENT,errno.EAGAIN) or time.monotonic()>=deadline:
                raise ValueError("기존 Wisp 창에 연결하지 못했습니다. 이전 버전이거나 시작 중일 수 있습니다. 기존 창의 파일 등록을 사용하세요.") from exc
            time.sleep(.12)
    with conn:
        try:
            check_peer(conn);send(conn,request);return validate_response(receive(conn,timeout=8))
        except (OSError,TimeoutError,UnicodeError,RecursionError) as exc:
            raise ValueError("기존 Wisp 창의 등록 결과를 확인하지 못했습니다. 재등록 전에 목록을 확인하세요.") from exc
