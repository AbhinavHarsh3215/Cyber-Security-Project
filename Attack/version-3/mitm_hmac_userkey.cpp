// mitm_hmac_userkey.cpp
// MITM demo with user-provided secret key for HMAC-SHA256
// Compile: g++ -std=c++17 mitm_hmac_userkey.cpp -o mitm_hmac_userkey -lcrypto -pthread

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/hmac.h>
#include <openssl/evp.h>

#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <vector>
#include <ctime>

using namespace std;

const int ATTACKER_PORT = 8000;
const int SERVER_PORT   = 9000;
const string HOST = "127.0.0.1";

// helpers
ssize_t read_n(int fd, void* buf, size_t n) {
    char* p=(char*)buf; size_t got=0;
    while(got<n) {
        ssize_t r=recv(fd,p+got,n-got,0);
        if(r<=0) return r;
        got+=r;
    }
    return (ssize_t)got;
}
ssize_t write_n(int fd, const void* buf, size_t n) {
    const char* p=(const char*)buf; size_t sent=0;
    while(sent<n) {
        ssize_t s=send(fd,p+sent,n-sent,0);
        if(s<=0) return s;
        sent+=s;
    }
    return (ssize_t)sent;
}
uint16_t to_net16(uint16_t x){ return htons(x); }
uint16_t from_net16(uint16_t x){ return ntohs(x); }
uint64_t to_net64(uint64_t x){
    uint32_t hi=htonl((uint32_t)(x>>32));
    uint32_t lo=htonl((uint32_t)(x&0xffffffffu));
    return ((uint64_t)lo<<32)|hi;
}
uint64_t from_net64(uint64_t x){
    uint32_t hi=ntohl((uint32_t)(x>>32));
    uint32_t lo=ntohl((uint32_t)(x&0xffffffffu));
    return ((uint64_t)lo<<32)|hi;
}

// compute HMAC-SHA256
vector<unsigned char> compute_hmac_sha256(const string& key,
                                          const unsigned char* data, size_t datalen) {
    unsigned int len=EVP_MAX_MD_SIZE;
    vector<unsigned char> out(len);
    HMAC(EVP_sha256(), key.data(), (int)key.size(), data, datalen, out.data(), &len);
    out.resize(len);
    return out;
}
bool verify_hmac(const vector<unsigned char>& a,const vector<unsigned char>& b){
    if(a.size()!=b.size()) return false;
    volatile unsigned char diff=0;
    for(size_t i=0;i<a.size();++i) diff|=a[i]^b[i];
    return diff==0;
}

// ---------- Server ----------
void run_server(){
    cout<<"Enter secret key (must match client): ";
    string key; getline(cin,key);

    cout << "[Server] Listening on port " << SERVER_PORT << "...\n";
    int s=socket(AF_INET,SOCK_STREAM,0);
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(SERVER_PORT);
    inet_pton(AF_INET,HOST.c_str(),&addr.sin_addr);
    bind(s,(sockaddr*)&addr,sizeof(addr));
    listen(s,1);
    int c=accept(s,nullptr,nullptr);
    cout<<"[Server] Connected. Reading...\n";

    uint16_t net_fnlen; read_n(c,&net_fnlen,sizeof(net_fnlen));
    uint16_t fnlen=from_net16(net_fnlen);
    string fname(fnlen,'\0'); read_n(c,&fname[0],fnlen);

    uint64_t net_flen; read_n(c,&net_flen,sizeof(net_flen));
    uint64_t flen=from_net64(net_flen);

    uint16_t net_siglen; read_n(c,&net_siglen,sizeof(net_siglen));
    uint16_t siglen=from_net16(net_siglen);
    vector<unsigned char> sig(siglen); read_n(c,sig.data(),siglen);

    vector<unsigned char> filebuf(flen);
    size_t off=0;
    while(off<flen){
        ssize_t r=read_n(c,filebuf.data()+off,min<uint64_t>(4096,flen-off));
        if(r<=0) break;
        off+=r;
    }

    vector<unsigned char> mysig=compute_hmac_sha256(key,filebuf.data(),filebuf.size());
    if(verify_hmac(mysig,sig)){
        cout<<"[Server] HMAC OK. Saving file.\n";
        string save="server_saved_"+to_string(time(nullptr))+"_"+fname;
        ofstream out(save,ios::binary);
        out.write((char*)filebuf.data(),filebuf.size());
        out.close();
    } else {
        cout<<"[Server] HMAC FAILED! Rejecting file.\n";
    }
    close(c); close(s);
}

// ---------- Attacker ----------
void run_attacker(){
    cout << "[Attacker] Listening on " << ATTACKER_PORT << " ...\n";
    int lf=socket(AF_INET,SOCK_STREAM,0);
    int opt=1; setsockopt(lf,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
    sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(ATTACKER_PORT);
    inet_pton(AF_INET,HOST.c_str(),&a.sin_addr);
    bind(lf,(sockaddr*)&a,sizeof(a));
    listen(lf,1);
    int c=accept(lf,nullptr,nullptr);

    int s=socket(AF_INET,SOCK_STREAM,0);
    sockaddr_in srv{}; srv.sin_family=AF_INET; srv.sin_port=htons(SERVER_PORT);
    inet_pton(AF_INET,HOST.c_str(),&srv.sin_addr);
    connect(s,(sockaddr*)&srv,sizeof(srv));

    // Just relay everything blindly
    char buf[4096];
    ssize_t r;
    while((r=recv(c,buf,sizeof(buf),0))>0){
        // save copy
        static ofstream cap("attacker_dump.bin",ios::app|ios::binary);
        cap.write(buf,r);
        // forward
        send(s,buf,r,0);
    }
    close(s); close(c); close(lf);
}

// ---------- Client ----------
void run_client(){
    cout<<"Enter secret key (must match server): ";
    string key; getline(cin,key);

    cout<<"Enter message to send:\n> ";
    string msg; getline(cin,msg);

    string fname="client_msg.txt";
    ofstream out(fname,ios::binary);
    out<<msg<<"\n"; out.close();

    ifstream in(fname,ios::binary|ios::ate);
    size_t sz=(size_t)in.tellg(); in.seekg(0);
    vector<unsigned char> filebuf(sz); in.read((char*)filebuf.data(),sz); in.close();

    vector<unsigned char> sig=compute_hmac_sha256(key,filebuf.data(),filebuf.size());

    int sock=socket(AF_INET,SOCK_STREAM,0);
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(ATTACKER_PORT);
    inet_pton(AF_INET,HOST.c_str(),&addr.sin_addr);
    connect(sock,(sockaddr*)&addr,sizeof(addr));

    uint16_t fnlen=(uint16_t)fname.size(); uint16_t net_fnlen=to_net16(fnlen);
    uint64_t net_flen=to_net64((uint64_t)filebuf.size());
    uint16_t siglen=(uint16_t)sig.size(); uint16_t net_siglen=to_net16(siglen);

    write_n(sock,&net_fnlen,sizeof(net_fnlen));
    write_n(sock,fname.data(),fnlen);
    write_n(sock,&net_flen,sizeof(net_flen));
    write_n(sock,&net_siglen,sizeof(net_siglen));
    write_n(sock,sig.data(),sig.size());
    write_n(sock,filebuf.data(),filebuf.size());
    close(sock);

    cout<<"[Client] Sent file with HMAC.\n";
}

// ---------- Main ----------
int main(){
    cout<<"Choose role: 1=server 2=attacker 3=client\n> ";
    int c; cin>>c; cin.ignore(numeric_limits<streamsize>::max(),'\n');
    if(c==1) run_server();
    else if(c==2) run_attacker();
    else if(c==3) run_client();
    else cout<<"Invalid choice\n";
}
