/* A tiny stdio client. No command evaluation, sockets, payload logs or stored state. */
#define _WIN32_WINNT 0x0602
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#include <stdio.h>
#include "pythonpath.h"

static HANDLE upstream, input, output;
/* A blocking pipe handle serializes a pending read with the next write.
   Give each direction its own event, including during initialize. */
static BOOL io(HANDLE h, BOOL is_read, void *buf, DWORD size, DWORD *count) {
    OVERLAPPED op={0};
    if(h==upstream) {
        op.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
        if(!op.hEvent) return FALSE;
    }
    BOOL ok=is_read? ReadFile(h,buf,size,count,op.hEvent?&op:NULL)
                   : WriteFile(h,buf,size,count,op.hEvent?&op:NULL);
    if (op.hEvent) {
        if(!ok && GetLastError()==ERROR_IO_PENDING)
            ok=GetOverlappedResult(h,&op,count,TRUE);
        CloseHandle(op.hEvent);
    }
    return ok;
}
static BOOL push(HANDLE dest, const char *p, DWORD len) {
    while (len) {
        DWORD written=0;
        if (!io(dest,FALSE,(void *)p,len,&written) || !written) return FALSE;
        p+=written;
        len-=written;
    }
    return TRUE;
}
static void relay(HANDLE src,HANDLE dst) {
    char buf[32768];
    DWORD got;
    while(io(src,TRUE,buf,sizeof(buf),&got) && got && push(dst,buf,got)) {}
}
static DWORD WINAPI receive(LPVOID arg) {
    (void)arg;
    relay(upstream,output);
    ExitProcess(0);
}
static BOOL same_user(HANDLE proc) {
    HANDLE t1=NULL, t2=NULL;
    BYTE a[512], b[512];
    DWORD n;
    BOOL ok=OpenProcessToken(proc,TOKEN_QUERY,&t1) &&
        OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&t2) &&
        GetTokenInformation(t1,TokenUser,a,sizeof(a),&n) &&
        GetTokenInformation(t2,TokenUser,b,sizeof(b),&n) &&
        EqualSid(((TOKEN_USER *)a)->User.Sid,((TOKEN_USER *)b)->User.Sid);
    if (t1) CloseHandle(t1);
    if (t2) CloseHandle(t2);
    return ok;
}
static BOOL verify_peer(void) {
    ULONG pid;
    WCHAR path[2048]; DWORD n=2048;
    if (!GetNamedPipeServerProcessId(upstream,&pid)) return FALSE;
    HANDLE proc=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if(!proc) return FALSE;
    BOOL ok=same_user(proc) && QueryFullProcessImageNameW(proc,0,path,&n) && _wcsicmp(path,PY_EXE)==0;
    CloseHandle(proc);
    return ok;
}
static BOOL connect_local(void) {
    WCHAR dir[2048],cmd[4608],name[120],lock[120];
    BY_HANDLE_FILE_INFORMATION inf;
    DWORD session;
    DWORD n=GetModuleFileNameW(NULL,dir,2048);
    if(!n || n>=2048 || !ProcessIdToSessionId(GetCurrentProcessId(),&session)) return FALSE;
    HANDLE file=CreateFileW(dir,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                            NULL,OPEN_EXISTING,0,NULL);
    if(file==INVALID_HANDLE_VALUE) return FALSE;
    BOOL ok=GetFileInformationByHandle(file,&inf);
    CloseHandle(file);
    if(!ok) return FALSE;
    WCHAR *tail=wcsrchr(dir,L'\\');
    if (!tail) return FALSE;
    *tail=0;
    swprintf(name,120,L"\\\\.\\pipe\\CodexShare-%lu-%08lx%08lx",session,inf.nFileIndexHigh,inf.nFileIndexLow);
    swprintf(lock,120,L"Local\\CodexShare-%lu-%08lx%08lx",session,inf.nFileIndexHigh,inf.nFileIndexLow);
    HANDLE mutex=CreateMutexW(NULL,FALSE,lock);
    if(!mutex) return FALSE;
    DWORD acquired=WaitForSingleObject(mutex,17000);
    if (acquired!=WAIT_OBJECT_0 && acquired!=WAIT_ABANDONED) { CloseHandle(mutex);return FALSE; }
    BOOL launched=FALSE;
    ULONGLONG until=GetTickCount64()+13000;
    for (;;) {
        upstream=CreateFileW(name,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,
                             FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,NULL);
        if(upstream!=INVALID_HANDLE_VALUE) break;
        DWORD err=GetLastError();
        if(GetTickCount64()>until) break;
        if(err==ERROR_PIPE_BUSY) { WaitNamedPipeW(name,500); continue; }
        if(err!=ERROR_FILE_NOT_FOUND) break;
        if(!launched) {
            STARTUPINFOW si={0}; PROCESS_INFORMATION pi={0}; si.cb=sizeof(si);
            si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
            if(swprintf(cmd,4608,L"\"%ls\" -I -B -X utf8 \"%ls\\broker.py\"",PY_EXE,dir)<0) break;
            if(!CreateProcessW(PY_EXE,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,dir,&si,&pi)) break;
            CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
            launched=TRUE;
        }
        Sleep(25);
    }
    ok=upstream!=INVALID_HANDLE_VALUE && verify_peer();
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    return ok;
}
int wmain(int argc, wchar_t **argv) {
    if(argc<3 || argc>24) return 2;
    char header[8192];
    int n=0;
    for(int i=1;i<argc;i++){
        if(wcspbrk(argv[i],L"\t\r\n")) return 2;
        int count=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,argv[i],-1,header+n,sizeof(header)-n,NULL,NULL);
        if(count<1 || n+count>=(int)sizeof(header)) return 2;
        n+=count;
        header[n-1]=i==argc-1?'\n':'\t';
    }
    input=GetStdHandle(STD_INPUT_HANDLE);output=GetStdHandle(STD_OUTPUT_HANDLE);
    if(!input||!output||!connect_local()) return 3;
    if(!push(upstream,header,n)) return 4;
    HANDLE th=CreateThread(NULL,0,receive,NULL,0,NULL);
    if(!th) return 5;
    CloseHandle(th);
    relay(input,upstream);
    /* Stdin EOF ends this client only. Other clients and the worker are untouched. */
    ExitProcess(0);
}
