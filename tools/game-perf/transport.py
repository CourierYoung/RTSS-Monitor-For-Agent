"""Windows-only, one private byte-stream pipe per client, no TCP or listening port."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path

K=C.WinDLL('kernel32',use_last_error=True)
A=C.WinDLL('advapi32',use_last_error=True)
P=C.c_void_p
DW=W.DWORD
H=W.HANDLE
class Security(C.Structure):
    _fields_=[("size",DW),("descriptor",P),("inheritable",W.BOOL)]
def fn(lib,name,restype,*args):
    f=getattr(lib,name)
    f.restype=restype
    f.argtypes=args
    return f
def check(x):
    if not x: raise C.WinError(C.get_last_error())
    return x

close=fn(K,"CloseHandle",W.BOOL,H)
getproc=fn(K,'GetCurrentProcess',H)
localfree=fn(K,'LocalFree',H,H)
def acl():
    token=H()
    check(fn(A,'OpenProcessToken',W.BOOL,H,DW,P)(getproc(),8,C.byref(token)))
    try:
        owner=C.create_string_buffer(512)
        size=DW()
        check(fn(A,'GetTokenInformation',W.BOOL,H,DW,P,DW,P)(token,1,owner,len(owner),C.byref(size)))
        sid=W.LPWSTR()
        check(fn(A,'ConvertSidToStringSidW',W.BOOL,P,P)(P.from_buffer(owner),C.byref(sid)))
        try:
            rule='D:P(A;;GA;;;'+sid.value+')'
            desc=P()
            check(fn(A,'ConvertStringSecurityDescriptorToSecurityDescriptorW',W.BOOL,W.LPCWSTR,DW,P,P)(rule,1,C.byref(desc),None))
            return Security(C.sizeof(Security),desc,False)
        finally:localfree(sid)
    finally:close(token)
ROOT=Path(__file__).resolve().parent
EXE=ROOT/'mcp-link.exe'
def pipe_name():
    session=DW()
    check(fn(K,'ProcessIdToSessionId',W.BOOL,DW,P)(os.getpid(),C.byref(session)))
    return fr'\\.\pipe\CodexShare-{session.value}-{EXE.stat().st_ino&0xffffffffffffffff:016x}'

newpipe=fn(K,"CreateNamedPipeW",H,W.LPCWSTR,DW,DW,DW,DW,DW,DW,P)
connect=fn(K,"ConnectNamedPipe",W.BOOL,H,P)
disconnect=fn(K,"DisconnectNamedPipe",W.BOOL,H)
read=fn(K,"ReadFile",W.BOOL,H,P,DW,P,P)
write=fn(K,"WriteFile",W.BOOL,H,P,DW,P,P)
class Overlapped(C.Structure):
    _fields_=[('internal',C.c_size_t),('high',C.c_size_t),('offset',C.c_uint64),('event',H)]
create_event=fn(K,'CreateEventW',H,P,W.BOOL,W.BOOL,W.LPCWSTR)
result=fn(K,'GetOverlappedResult',W.BOOL,H,P,P,W.BOOL)
def io(func,handle,*args):
    op=Overlapped()
    op.event=check(create_event(None,True,False,None))
    size=DW()
    try:
        if not func(handle,*args,C.byref(op)):
            status=C.get_last_error()
            if status==535 and func is connect:return True
            if status!=997:return False
            if not result(handle,C.byref(op),C.byref(size),True):return False
            if func is not connect:C.cast(args[-1],C.POINTER(DW))[0]=size.value
        return True
    finally:close(op.event)
client_pid=fn(K,'GetNamedPipeClientProcessId',W.BOOL,H,P)
open_process=fn(K,'OpenProcess',H,DW,W.BOOL,DW)
image=fn(K,'QueryFullProcessImageNameW',W.BOOL,H,DW,W.LPWSTR,P)
def authenticated(h):
    pid=DW()
    if not client_pid(h,C.byref(pid)):return False
    p=open_process(0x1000,False,pid.value)
    if not p:return False
    try:
        buf=C.create_unicode_buffer(2048)
        n=DW(len(buf))
        return bool(image(p,0,buf,C.byref(n))) and Path(buf.value)==EXE
    finally:close(p)
def accept(on_connect):
    name=pipe_name()
    sec=acl()
    first=True
    while True:
        pipe=newpipe(name,3|0x40000000|(0x80000 if first else 0),8,255,65536,65536,1000,C.byref(sec))
        if pipe==P(-1).value:raise C.WinError(C.get_last_error())
        first=False
        if io(connect,pipe) and authenticated(pipe):
            on_connect(pipe)
        else:
            disconnect(pipe)
            close(pipe)
def lines(h):
    buf=C.create_string_buffer(32768)
    n=DW()
    data=bytearray()
    while io(read,h,buf,len(buf),C.byref(n)) and n.value:
        start=len(data)
        data.extend(buf.raw[:n.value])
        while True:
            end=data.find(b'\n',start)
            if end<0:break
            yield bytes(data[:end])
            del data[:end+1]
            start=0
        if len(data)>32*1024*1024:raise ValueError("request too large")
def send(h,data):
    n=DW()
    while data:
        if not io(write,h,data,len(data),C.byref(n)) or not n.value:raise BrokenPipeError()
        data=data[n.value:]

# Put only the worker we created (and its launcher's children) in a private job.
# The kernel reclaims these children even after an unexpected broker shutdown.
class Limits(C.Structure):
    _fields_=[('user',C.c_int64),('job',C.c_int64),('flags',DW),('min',C.c_size_t),
              ('max',C.c_size_t),('count',DW),('affinity',C.c_size_t),('priority',DW),('schedule',DW)]
class Extended(C.Structure):
    _fields_=[('basic',Limits),('io',C.c_uint64*6),('memory',C.c_size_t*4)]
job_new=fn(K,'CreateJobObjectW',H,P,W.LPCWSTR)
job_config=fn(K,'SetInformationJobObject',W.BOOL,H,DW,P,DW)
job_assign=fn(K,'AssignProcessToJobObject',W.BOOL,H,H)
def own(proc):
    h=check(job_new(None,None))
    try:
        spec=Extended()
        spec.basic.flags=0x2000
        check(job_config(h,9,C.byref(spec),C.sizeof(spec)))
        check(job_assign(h,proc._handle))
        return h
    except Exception:
        close(h)
        raise
