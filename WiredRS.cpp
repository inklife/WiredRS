#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <string>
#include <atomic>
#include <ctime>
#include <vector>
#pragma comment(lib,"iphlpapi.lib")
#pragma comment(lib,"ws2_32.lib")

using Time = ULONGLONG;
using Frame = std::array<unsigned char,70>;
// Configure these four values for the wired adapter to monitor. They are
// intentionally placeholders in the public source. Keep the GUID in the Npcap
// device path and event names consistent with the target adapter.
constexpr GUID target={0x00000000,0x0000,0x0000,{0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}};
constexpr BYTE mac[]={0x00,0x00,0x00,0x00,0x00,0x00};
constexpr char dev[]=R"(\Device\NPF_{00000000-0000-0000-0000-000000000000})";
constexpr wchar_t quitName[]=L"Local\\WiredRS-00000000-quit";
constexpr wchar_t checkName[]=L"Local\\WiredRS-00000000-status";
constexpr Time never=~Time(0);
static std::wstring dir;
static HANDLE changed;
static std::atomic<ULONG64> luid{0};

static void logLine(const char* fmt,...){
    const auto path=dir+L"WiredRS.log";
    WIN32_FILE_ATTRIBUTE_DATA fa{};
    if(GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&fa) && fa.nFileSizeLow>262144)
        MoveFileExW(path.c_str(),(path+L".1").c_str(),MOVEFILE_REPLACE_EXISTING);
    FILE* f=nullptr;
    if(_wfopen_s(&f,path.c_str(),L"ab") || !f)return;
    SYSTEMTIME t{};GetLocalTime(&t);
    fprintf(f,"%04u-%02u-%02u %02u:%02u:%02u.%03u ",t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);
    va_list va;va_start(va,fmt);vfprintf(f,fmt,va);va_end(va);
    fputs("\r\n",f);fclose(f);
}

struct State {
    bool known=true,up=false,v4=false,global=false,route=false,ll=false;
    std::int64_t lease=0;
    ULONG index=0;
    IN6_ADDR src{};
    bool ok()const{return global && route;}
    bool canSend()const{return known && up && ll && !ok();}
    unsigned bits()const{return known+2*up+4*v4+8*global+16*route+32*ll;}
};
// Match the DHCP record to this adapter and to a preferred unicast address.
// An unavailable, expired or mismatched record can never arm the fast path.
static std::int64_t getLease(ULONG index,ULONG addr){
    ULONG size=16*1024;
    for(int pass=0;pass<3 && size<=4*1024*1024;pass++){
        std::vector<BYTE> buf(size);
        auto first=reinterpret_cast<PIP_ADAPTER_INFO>(buf.data());
        DWORD rc=GetAdaptersInfo(first,&size);
        if(rc==ERROR_BUFFER_OVERFLOW)continue;
        if(rc!=NO_ERROR)return 0;
        for(auto p=first;p;p=p->Next){
            if(p->Index!=index || !p->DhcpEnabled || p->AddressLength!=6 ||
               memcmp(p->Address,mac,6) || p->LeaseObtained<=0 ||
               p->LeaseExpires<=std::time(nullptr))continue;
            for(auto ip=&p->IpAddressList;ip;ip=ip->Next){
                IN_ADDR v{};
                if(InetPtonA(AF_INET,ip->IpAddress.String,&v)==1 && v.s_addr==addr)
                    return p->LeaseObtained;
            }
        }
        break;
    }
    return 0;
}
static State sample(){
    State s; NET_LUID id{};
    if(ConvertInterfaceGuidToLuid(&target,&id)!=NO_ERROR){luid=0;return s;}
    luid=id.Value;
    MIB_IF_ROW2 nic{};nic.InterfaceLuid=id;
    if(GetIfEntry2(&nic)!=NO_ERROR){s.known=false;return s;}
    s.index=nic.InterfaceIndex;
    if(nic.Type!=IF_TYPE_ETHERNET_CSMACD || nic.PhysicalAddressLength!=6 ||
       memcmp(nic.PhysicalAddress,mac,6) || nic.OperStatus!=IfOperStatusUp ||
       nic.MediaConnectState!=MediaConnectStateConnected)return s;
    MIB_IPINTERFACE_ROW ip{}; InitializeIpInterfaceEntry(&ip);
    ip.Family=AF_INET6;ip.InterfaceLuid=id;
    if(GetIpInterfaceEntry(&ip)!=NO_ERROR || !ip.Connected || ip.DisableDefaultRoutes ||
       ip.AdvertisingEnabled || ip.RouterDiscoveryBehavior!=RouterDiscoveryEnabled)return s;
    s.up=true;
    PMIB_UNICASTIPADDRESS_TABLE a=nullptr;
    if(GetUnicastIpAddressTable(AF_UNSPEC,&a)!=NO_ERROR){s.known=false;return s;}
    ULONG dhcp=0;
    for(ULONG k=0;k<a->NumEntries;k++){
        const auto& e=a->Table[k];
        if(e.InterfaceLuid.Value!=id.Value || !e.ValidLifetime || e.DadState!=IpDadStatePreferred || e.SkipAsSource)continue;
        if(e.Address.si_family==AF_INET){
            const auto x=ntohl(e.Address.Ipv4.sin_addr.s_addr);
            if(e.PrefixOrigin==IpPrefixOriginDhcp && x && (x>>16)!=0xa9fe)dhcp=e.Address.Ipv4.sin_addr.s_addr;
        }else if(e.Address.si_family==AF_INET6){
            const auto& x=e.Address.Ipv6.sin6_addr;
            if(IN6_IS_ADDR_LINKLOCAL(&x)){s.src=x;s.ll=true;}
            if((x.u.Byte[0]&0xe0)==0x20)s.global=true;
        }
    }
    FreeMibTable(a);
    PMIB_IPFORWARD_TABLE2 routes=nullptr;
    if(GetIpForwardTable2(AF_UNSPEC,&routes)!=NO_ERROR){s.known=false;return s;}
    for(ULONG k=0;k<routes->NumEntries;k++){
        const auto& r=routes->Table[k];
        if(r.InterfaceLuid.Value!=id.Value || r.DestinationPrefix.PrefixLength || !r.ValidLifetime || r.Loopback)continue;
        if(r.DestinationPrefix.Prefix.si_family==AF_INET && r.NextHop.Ipv4.sin_addr.s_addr)s.v4=dhcp!=0;
        if(r.DestinationPrefix.Prefix.si_family==AF_INET6 && !IN6_IS_ADDR_UNSPECIFIED(&r.NextHop.Ipv6.sin6_addr))s.route=true;
    }
    FreeMibTable(routes);
    if(s.v4)s.lease=getLease(s.index,dhcp);
    return s;
}

// Each recovery episode gets at most four tries. A new DHCP-ready transition
// supersedes a pending link fallback. Notifications never postpone an existing timer.
struct Plan {
    bool up=false,confirmed=false,ok=false;
    std::int64_t lastLease=0,previous=0,linkEpoch=0;
    Time linkTick=0,recheck=never;
    unsigned probe=0;
    int tries=0;Time at=never,backstop=never,notBefore=0;
    void observe(const State& s,Time now,std::int64_t utc=std::time(nullptr)){
        if(!s.known)return;
        if(!s.up){
            auto saved=lastLease;*this=Plan{};lastLease=saved;return;
        }
        if(!up){linkEpoch=utc;linkTick=now;previous=lastLease;}
        if(s.lease>0)lastLease=s.lease;
        // LeaseObtained is Unix time in whole seconds. All timers use monotonic
        // time. A backwards clock correction cannot promote the pre-link lease.
        const bool valid=s.v4 && s.lease>0 && s.lease!=previous &&
                         s.lease>=linkEpoch && s.lease<=utc;
        if(s.ok()){
            at=backstop=recheck=never;tries=0;probe=0;
        }else{
            const bool start=!up||ok;
            if(start){
                tries=0;probe=0;
                backstop=std::max(linkTick+90000,now+5000);
                at=backstop;
            }
            if(valid && (start||!confirmed) && tries==0)at=now+5000;
            if(!valid && confirmed && !tries)at=backstop;
            // Avoid continuous polling. Address notifications may precede the
            // lease timestamp update, even if the numeric address never changes.
            if(!s.v4 || valid || tries || now>=backstop){
                recheck=never;probe=0;
            }else if(recheck==never || recheck<=now){
                recheck=std::min(backstop,now+(500ULL<<std::min(probe,4u)));
                ++probe;
            }
            if(at!=never)at=std::max(at,notBefore);
        }
        up=true;confirmed=valid;ok=s.ok();
    }
    void tried(Time now){
        constexpr unsigned delay[]={10000,20000,40000};
        notBefore=now+5000;
        at=tries<3?now+delay[tries]:never;
        ++tries;
    }
};
static Frame makeFrame(const IN6_ADDR& src){
    // Standard ICMPv6 type 133 with the actual interface's link-local address
    // and source link-layer address option. No configurable packet fields.
    Frame f{};
    f[0]=f[1]=0x33;f[5]=2;memcpy(f.data()+6,mac,6);
    f[12]=0x86;f[13]=0xdd;f[14]=0x60;f[19]=16;f[20]=58;f[21]=255;
    memcpy(f.data()+22,&src,16);f[38]=0xff;f[39]=2;f[53]=2;
    f[54]=133;f[62]=1;f[63]=1;memcpy(f.data()+64,mac,6);
    unsigned sum=16+58;
    for(size_t i=22;i<f.size();i+=2)sum+=(unsigned(f[i])<<8)+f[i+1];
    while(sum>>16)sum=(sum&0xffff)+(sum>>16);
    sum^=0xffff;f[56]=BYTE(sum>>8);f[57]=BYTE(sum);return f;
}
struct Pcap {
    HMODULE dll=nullptr;
    using Open=void* (__cdecl*)(const char*,int,int,int,char*);
    using Close=void (__cdecl*)(void*);
    using Send=int (__cdecl*)(void*,const unsigned char*,int);
    using Dlt=int (__cdecl*)(void*);
    Open open=nullptr;Close close=nullptr;Send send=nullptr;Dlt type=nullptr;
    void* handle=nullptr;
    ~Pcap(){if(handle)close(handle);if(dll)FreeLibrary(dll);}
    bool load(){
        wchar_t sys[MAX_PATH]{};
        if(!GetSystemDirectoryW(sys,MAX_PATH))return false;
        const auto path=std::wstring(sys)+L"\\Npcap\\wpcap.dll";
        dll=LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!dll){logLine("Npcap load failed, error=%lu",GetLastError());return false;}
        open=reinterpret_cast<Open>(GetProcAddress(dll,"pcap_open_live"));
        close=reinterpret_cast<Close>(GetProcAddress(dll,"pcap_close"));
        send=reinterpret_cast<Send>(GetProcAddress(dll,"pcap_sendpacket"));
        type=reinterpret_cast<Dlt>(GetProcAddress(dll,"pcap_datalink"));
        if(!open||!close||!send||!type)return false;
        char why[512]{};handle=open(dev,96,0,100,why);
        if(!handle){logLine("Npcap open failed: %.240s",why);return false;}
        return type(handle)==1;
    }
};
static void attempt(int n){
    Pcap p;
    if(!p.load()){logLine("attempt %d: Npcap unavailable",n);return;}
    State s=sample(); // Recheck immediately before sending, including after opening Npcap.
    if(!s.canSend()){logLine("attempt %d cancelled: state changed",n);return;}
    auto f=makeFrame(s.src);
    int result=p.send(p.handle,f.data(),int(f.size()));
    logLine("if=%lu RS attempt=%d result=%d",s.index,n,result);
}
static void wake(ULONG64 id){
    auto targetId=luid.load();
    if(!targetId||!id||id==targetId)SetEvent(changed);
}
static void CALLBACK iface(void*,PMIB_IPINTERFACE_ROW r,MIB_NOTIFICATION_TYPE){wake(r?r->InterfaceLuid.Value:0);}
static void CALLBACK addr(void*,PMIB_UNICASTIPADDRESS_ROW r,MIB_NOTIFICATION_TYPE){wake(r?r->InterfaceLuid.Value:0);}
static void CALLBACK route(void*,PMIB_IPFORWARD_ROW2 r,MIB_NOTIFICATION_TYPE){
    if(!r || !r->DestinationPrefix.PrefixLength)wake(r?r->InterfaceLuid.Value:0);
}
static void report(const State& s,const Plan& p,Time now){
    logLine("if=%lu known=%d active=%d dhcp4+gw=%d lease=%lld link_epoch=%lld fresh=%d linklocal=%d global6=%d default6=%d attempts=%d next_ms=%lld",
        s.index,s.known,s.up,s.v4,s.lease,p.linkEpoch,p.confirmed,s.ll,s.global,s.route,p.tries,
        p.at==never?-1LL:static_cast<long long>(std::max(now,p.at)-now));
}
static int run(){
    HANDLE stop=CreateEventW(nullptr,TRUE,FALSE,quitName);
    if(!stop)return 2;
    if(GetLastError()==ERROR_ALREADY_EXISTS){CloseHandle(stop);return 0;}
    HANDLE status=CreateEventW(nullptr,FALSE,FALSE,checkName);
    changed=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    if(!changed||!status)return 3;
    HANDLE a=nullptr,b=nullptr,c=nullptr;
    DWORD err=NotifyIpInterfaceChange(AF_UNSPEC,iface,nullptr,FALSE,&a);
    if(!err)err=NotifyUnicastIpAddressChange(AF_UNSPEC,addr,nullptr,FALSE,&b);
    if(!err)err=NotifyRouteChange2(AF_UNSPEC,route,nullptr,FALSE,&c);
    logLine("start version=1.1 pid=%lu notification_error=%lu",GetCurrentProcessId(),err);
    HANDLE ev[]={stop,status,changed};Plan p;unsigned last=~0u;DWORD why=1;
    while(!err){
        Time now=GetTickCount64();auto s=sample();
        p.observe(s,now);
        const auto key=s.bits()+(p.confirmed?64u:0u);
        if(key!=last || why==1){report(s,p,now);last=key;}
        if(p.at!=never && now>=p.at && s.known){
            if(s.canSend())attempt(p.tries+1);
            else logLine("skip: no eligible link-local address");
            p.tried(GetTickCount64());
        }
        now=GetTickCount64();
        Time due=std::min(p.at,p.recheck);
        DWORD wait=!s.known?5000:(due==never?INFINITE:DWORD(std::max(now,due)-now));
        why=WaitForMultipleObjects(3,ev,FALSE,wait);
        if(why==WAIT_OBJECT_0)break;
        if(why==WAIT_FAILED){err=GetLastError();break;}
        if(why==WAIT_OBJECT_0+2 && WaitForSingleObject(stop,150)==WAIT_OBJECT_0)break;
    }
    if(a)CancelMibChangeNotify2(a);
    if(b)CancelMibChangeNotify2(b);
    if(c)CancelMibChangeNotify2(c);
    logLine("stopped error=%lu",err);
    CloseHandle(changed);CloseHandle(status);CloseHandle(stop);return err?4:0;
}
static int selfTest(){
    State s;s.up=s.ll=s.global=s.route=s.v4=true;
    s.lease=900;
    Plan p;p.observe(s,0,1000);if(p.at!=never||s.canSend())return 11;
    s.up=false;p.observe(s,100,1000);if(p.at!=never)return 12;
    s.up=true;s.global=s.route=false;s.v4=false;s.lease=0;p.observe(s,1000,1001);if(p.at!=91000)return 13;
    s.v4=true;s.lease=1041;p.observe(s,41000,1041);if(p.at!=46000||!s.canSend())return 14;
    p.observe(s,43000,1043);if(p.at!=46000)return 15;
    for(Time t:{46000ULL,56000ULL,76000ULL,116000ULL}){
        p.observe(s,t,1000+t/1000);
        if(p.at!=t)return 16;
        p.tried(t);
    }
    p.observe(s,120000,1120);if(p.at!=never||p.tries!=4)return 17;
    s.route=s.global=true;p.observe(s,121000,1121);if(p.at!=never||p.tries)return 18;
    s.route=false;p.observe(s,122000,1122);if(p.at!=127000)return 19;
    s.route=true;p.observe(s,123000,1123);if(p.at!=never)return 20;
    s.global=false;s.ll=false;p.observe(s,124000,1124);if(s.canSend())return 21;
    s.up=false;p.observe(s,125000,1125);if(p.at!=never)return 22;
    s.up=s.ll=true;s.v4=true;p.observe(s,126000,1126);s.v4=false;s.lease=0;p.observe(s,128000,1128);
    if(p.at!=216000)return 23;
    s.v4=true;s.lease=1166;p.observe(s,166000,1166);if(p.at!=171000)return 24;
    // Replay the real 01:25:34 link-up: cached dual stack, loss of IPv6,
    // DHCP timeout, then a new lease for the same IPv4 address at 01:26:18.
    Plan r;State x;x.up=x.ll=x.global=x.route=x.v4=true;x.lease=1798563923;
    r.observe(x,0,1798565100);r.observe(State{},3038,1798565123);
    r.observe(x,14228,1798565134);x.global=x.route=false;
    for(Time t:{15229ULL,20255ULL,30273ULL}){
        r.observe(x,t,1798565120+t/1000);
        if(r.confirmed || r.at!=104228 || r.recheck==never)return 31;
    }
    x.v4=false;x.lease=0;r.observe(x,40592,1798565160);
    if(r.at!=104228 || r.recheck!=never)return 32;
    x.v4=true;x.lease=1798565178;r.observe(x,58682,1798565178);
    if(!r.confirmed || r.at!=63682 || r.recheck!=never)return 33;
    r.observe(x,63682,1798565183);if(r.at!=63682)return 34;
    r.tried(63682);x.global=x.route=true;r.observe(x,63859,1798565183);
    if(r.at!=never||r.recheck!=never)return 35;
    // Late lease publication without a new address event, backwards time step,
    // same-second reconnect and failure of the API must all be safe.
    Plan q;x.global=x.route=false;x.lease=600;q.observe(x,0,800);
    if(q.confirmed||q.at!=90000||q.recheck!=500)return 36;
    x.lease=800;q.observe(x,500,800);if(!q.confirmed||q.at!=5500)return 37;
    q.observe(State{},510,800);q.observe(x,700,800);
    if(q.confirmed||q.at!=90700)return 38;
    q.observe(State{},800,800);q.observe(x,900,500);q.observe(x,1500,801);
    if(q.confirmed||q.at!=90900)return 39;
    x.lease=0;q.observe(x,90900,890);if(q.at!=90900||q.recheck!=never)return 40;
    logLine("PASS 01:25 replay: old lease blocked both sends; new lease 1798565178 -> 01:26:23.682; RA cancels retries");
    logLine("PASS delayed lease, same-second reconnect, clock rollback, unavailable lease and 90s fallback");
    IN6_ADDR ip{};if(InetPtonA(AF_INET6,"fe80::1",&ip)!=1)return 25;
    auto f=makeFrame(ip);
    char hex[141]{};
    for(size_t i=0;i<f.size();i++)sprintf_s(hex+2*i,sizeof(hex)-2*i,"%02x",unsigned(f[i]));
    if(f.size()!=70 || f[0]!=0x33 || f[1]!=0x33 || f[12]!=0x86 || f[13]!=0xdd || f[54]!=133)return 26;
    logLine("PASS recovery schedule, cancellation, fallback and exact 70-byte RS comparison");
    return 0;
}
int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR arg,int){
    wchar_t path[32768]{};
    if(!GetModuleFileNameW(nullptr,path,32768))return 1;
    dir=path;dir.resize(dir.find_last_of(L"\\/")+1);
    if(!wcscmp(arg,L"--stop")||!wcscmp(arg,L"--status")){
        HANDLE h=OpenEventW(EVENT_MODIFY_STATE,FALSE,!wcscmp(arg,L"--stop")?quitName:checkName);
        if(!h)return 5;
        BOOL sent=SetEvent(h);CloseHandle(h);return sent?0:6;
    }
    WSADATA w{};if(WSAStartup(MAKEWORD(2,2),&w))return 7;
    int rc=0;
    if(!wcscmp(arg,L"--self-test"))rc=selfTest();
    else if(!wcscmp(arg,L"--check")){
        auto s=sample();Plan p;p.observe(s,GetTickCount64());report(s,p,GetTickCount64());
        Pcap pc;bool opened=pc.load();logLine("check Npcap Ethernet=%d; no packet sent",opened);
        rc=opened && s.up && s.ll?0:8;
    }else if(!*arg)rc=run();
    else rc=9;
    WSACleanup();return rc;
}
