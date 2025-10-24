// mitm_hmac.cpp
// MITM demo with HMAC-SHA256 protection (educational; localhost only).
// Compile: g++ -std=c++17 mitm_hmac.cpp -o mitm_hmac -lcrypto -pthread
//
// Usage: open 3 WSL terminals:
//  - ./mitm_hmac  -> choose 1 = server
//  - ./mitm_hmac  -> choose 2 = attacker
//  - ./mitm_hmac  -> choose 3 = client
//
// Client will prompt for a short message, compute HMAC with SHARED_KEY, send signature + file.
// Server verifies HMAC and accepts/rejects.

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

const int ATTACKER_PORT = 8000; // client -> attacker
const int SERVER_PORT   = 9000; // attacker -> server
const string HOST = "127.0.0.1";

// Shared secret (in real life this is secret & distributed via secure channel)
const unsigned char SHARED_KEY[] = "supersecret_shared_key_123"; // demo only
const size_t SHARED_KEY_LEN = sizeof(SHARED_KEY)-1;

// small read/write helpers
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

// network-endian helpers
uint16_t to_net16(uint16_t x){ return htons(x); }
uint16_t from_net16(uint16_t x){ return ntohs(x); }
uint64_t to_net64(uint64_t x){
    uint32_t hi = htonl((uint32_t)(x>>32));
    uint32_t lo = htonl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo<<32)|hi;
}
uint64_t from_net64(uint64_t x){
    uint32_t hi = ntohl((uint32_t)(x>>32));
    uint32_t lo = ntohl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo<<32)|hi;
}

// compute HMAC-SHA256 of data buffer
vector<unsigned char> compute_hmac_sha256(const unsigned char* key, size_t keylen,
                                          const unsigned char* data, size_t datalen) {
    unsigned int len = EVP_MAX_MD_SIZE;
    vector<unsigned char> out(len);
    unsigned char* res = HMAC(EVP_sha256(), key, (int)keylen, data, datalen, out.data(), &len);
    out.resize(len);
    return out;
}

// verify HMAC
bool verify_hmac(const vector<unsigned char>& a, const vector<unsigned char>& b) {
    if (a.size() != b.size()) return false;
    volatile unsigned char diff = 0;
    for (size_t i=0;i<a.size();++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

// ---------- Server ----------
void run_server(){
    cout << "[Server] Listening on port " << SERVER_PORT << "...\n";
    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (bind(s,(sockaddr*)&addr,sizeof(addr))!=0){ perror("bind"); close(s); return; }
    if (listen(s,1)!=0){ perror("listen"); close(s); return; }
    int c = accept(s,nullptr,nullptr);
    if (c<0){ perror("accept"); close(s); return; }
    cout << "[Server] Connected (from attacker). Reading header...\n";

    // [uint16_t fname_len][fname][uint64_t file_len][uint16_t sig_len][sig][file bytes]
    uint16_t net_fnlen;
    if (read_n(c,&net_fnlen,sizeof(net_fnlen))!=sizeof(net_fnlen)){ cerr<<"[Server] hdr err\n"; close(c); close(s); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    string fname(fnlen,'\0');
    if (read_n(c,&fname[0],fnlen)!=fnlen){ cerr<<"[Server] fname err\n"; close(c); close(s); return; }

    uint64_t net_flen;
    if (read_n(c,&net_flen,sizeof(net_flen))!=sizeof(net_flen)){ cerr<<"[Server] filelen err\n"; close(c); close(s); return; }
    uint64_t flen = from_net64(net_flen);

    uint16_t net_siglen;
    if (read_n(c,&net_siglen,sizeof(net_siglen))!=sizeof(net_siglen)){ cerr<<"[Server] siglen err\n"; close(c); close(s); return; }
    uint16_t siglen = from_net16(net_siglen);
    vector<unsigned char> recv_sig(siglen);
    if (read_n(c,recv_sig.data(),siglen)!=siglen){ cerr<<"[Server] sig read err\n"; close(c); close(s); return; }

    // read file into memory (small demo)
    vector<unsigned char> filebuf((size_t)flen);
    size_t offset=0;
    while (offset < flen) {
        ssize_t r = read_n(c, filebuf.data()+offset, (size_t)min<uint64_t>(4096, flen-offset));
        if (r<=0){ cerr<<"[Server] file read err\n"; close(c); close(s); return; }
        offset += (size_t)r;
    }

    // compute own HMAC
    vector<unsigned char> mysig = compute_hmac_sha256(SHARED_KEY, SHARED_KEY_LEN, filebuf.data(), filebuf.size());
    if (verify_hmac(mysig, recv_sig)) {
        cout << "[Server] HMAC verified. Saving file.\n";
        string save = "server_saved_" + to_string(time(nullptr)) + "_" + fname;
        ofstream out(save, ios::binary);
        out.write((char*)filebuf.data(), filebuf.size());
        out.close();
        cout << "[Server] Saved as: " << save << "\n";
    } else {
        cout << "[Server] HMAC verification FAILED! Rejecting file.\n";
    }

    close(c); close(s);
}

// ---------- Attacker (proxy) ----------
void run_attacker(){
    cout << "[Attacker] Listening on port " << ATTACKER_PORT << " ...\n";
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    int opt=1; setsockopt(listenfd,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
    sockaddr_in aaddr{}; aaddr.sin_family=AF_INET; aaddr.sin_port=htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &aaddr.sin_addr);
    if (bind(listenfd,(sockaddr*)&aaddr,sizeof(aaddr))!=0){ perror("bind"); close(listenfd); return; }
    if (listen(listenfd,1)!=0){ perror("listen"); close(listenfd); return; }
    int c = accept(listenfd,nullptr,nullptr);
    if (c<0){ perror("accept"); close(listenfd); return; }
    cout << "[Attacker] Client connected. Connecting to server...\n";

    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in srv{}; srv.sin_family=AF_INET; srv.sin_port=htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &srv.sin_addr);
    if (connect(s,(sockaddr*)&srv,sizeof(srv))!=0){ cerr<<"[Attacker] cannot connect to server\n"; close(c); close(listenfd); return; }

    // Read header pieces from client sequentially
    uint16_t net_fnlen;
    if (read_n(c,&net_fnlen,sizeof(net_fnlen))!=sizeof(net_fnlen)){ cerr<<"[Attacker] hdr err\n"; goto CLEANUP; }
    uint16_t fnlen = from_net16(net_fnlen);
    string fname(fnlen,'\0');
    if (read_n(c,&fname[0],fnlen)!=fnlen){ cerr<<"[Attacker] fname err\n"; goto CLEANUP; }

    uint64_t net_flen;
    if (read_n(c,&net_flen,sizeof(net_flen))!=sizeof(net_flen)){ cerr<<"[Attacker] filelen err\n"; goto CLEANUP; }
    uint64_t flen = from_net64(net_flen);

    uint16_t net_siglen;
    if (read_n(c,&net_siglen,sizeof(net_siglen))!=sizeof(net_siglen)){ cerr<<"[Attacker] siglen err\n"; goto CLEANUP; }
    uint16_t siglen = from_net16(net_siglen);
    vector<unsigned char> sig(siglen);
    if (read_n(c,sig.data(),siglen)!=siglen){ cerr<<"[Attacker] sig read err\n"; goto CLEANUP; }

    // read file bytes
    vector<unsigned char> filebuf((size_t)flen);
    size_t off=0;
    while (off < flen) {
        ssize_t r = read_n(c, filebuf.data()+off, (size_t)min<uint64_t>(4096, flen-off));
        if (r<=0){ cerr<<"[Attacker] file read err\n"; goto CLEANUP; }
        off += (size_t)r;
    }

    // Save a captured copy (attacker)
    string capname = "attacker_captured_" + to_string(time(nullptr)) + "_" + fname;
    ofstream cap(capname, ios::binary);
    cap.write((char*)filebuf.data(), filebuf.size());
    cap.close();
    cout << "[Attacker] Captured and saved: " << capname << "\n";

    // PRESENTATION CHOICE: attacker can optionally modify the file here to demonstrate rejection.
    cout << "[Attacker] Do you want to (1) forward unchanged or (2) modify content before forwarding? Enter 1 or 2: ";
    int choice = 1; if (!(cin >> choice)) choice = 1;
    if (choice == 2) {
        // simple tamper: append text to filebuf
        string tamper = "\n--MODIFIED BY ATTACKER--\n";
        size_t old = filebuf.size();
        filebuf.resize(old + tamper.size());
        memcpy(filebuf.data()+old, tamper.data(), tamper.size());
        cout << "[Attacker] File modified (" << tamper.size() << " bytes appended).\n";
        // note: attacker does NOT have the secret key, so cannot recompute a valid HMAC
    }

    // Forward header+sig+file to server (note: if attacker modified file, signature will not match)
    if (write_n(s,&net_fnlen,sizeof(net_fnlen))!=sizeof(net_fnlen) ||
        write_n(s,fname.data(),fnlen) != (ssize_t)fnlen) { cerr<<"[Attacker] forward fname failed\n"; goto CLEANUP; }

    // If file modified, update flen in header to new length and send that instead
    uint64_t send_flen = filebuf.size();
    uint64_t net_send_flen = to_net64(send_flen);
    if (write_n(s,&net_send_flen,sizeof(net_send_flen))!=sizeof(net_send_flen)){ cerr<<"[Attacker] forward flen failed\n"; goto CLEANUP; }

    // Forward signature length and signature (original signature, attacker didn't recompute it)
    if (write_n(s,&net_siglen,sizeof(net_siglen))!=sizeof(net_siglen) ||
        write_n(s,sig.data(),siglen)!=siglen) { cerr<<"[Attacker] forward sig failed\n"; goto CLEANUP; }

    // Forward file bytes (maybe modified)
    size_t sent = 0;
    while (sent < filebuf.size()) {
        size_t chunk = min<size_t>(4096, filebuf.size()-sent);
        if (write_n(s, filebuf.data()+sent, chunk) != (ssize_t)chunk) { cerr<<"[Attacker] forward data failed\n"; goto CLEANUP; }
        sent += chunk;
    }

    cout << "[Attacker] Forwarded to server. Done.\n";

CLEANUP:
    close(s);
    close(c);
    close(listenfd);
}

// ---------- Client ----------
void run_client(){
    cout << "Enter a short message to put in the file (one line):\n> ";
    string line; getline(cin,line); if (line.size()==0) getline(cin,line);
    string filename = "client_msg.txt";
    ofstream out(filename, ios::binary);
    out << line << "\n";
    out.close();
    cout << "[Client] Wrote '"<<line<<"' to "<<filename<<"\n";

    // read file bytes
    ifstream in(filename, ios::binary | ios::ate);
    if (!in) { cerr<<"[Client] cannot open file\n"; return; }
    size_t sz = (size_t)in.tellg(); in.seekg(0);
    vector<unsigned char> filebuf(sz);
    in.read((char*)filebuf.data(), sz);
    in.close();

    // compute HMAC
    vector<unsigned char> sig = compute_hmac_sha256(SHARED_KEY, SHARED_KEY_LEN, filebuf.data(), filebuf.size());
    cout << "[Client] Computed HMAC-SHA256 signature ("<<sig.size()<<" bytes).\n";

    // connect to attacker (proxy)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (connect(sock,(sockaddr*)&addr,sizeof(addr))!=0){ cerr<<"[Client] cannot connect to attacker\n"; close(sock); return; }

    // send [fname_len][fname][file_len][sig_len][sig][file]
    uint16_t fnlen = (uint16_t)filename.size();
    uint16_t net_fnlen = to_net16(fnlen);
    uint64_t net_flen = to_net64((uint64_t)filebuf.size());
    uint16_t siglen = (uint16_t)sig.size();
    uint16_t net_siglen = to_net16(siglen);

    write_n(sock,&net_fnlen,sizeof(net_fnlen));
    write_n(sock,filename.data(),fnlen);
    write_n(sock,&net_flen,sizeof(net_flen));
    write_n(sock,&net_siglen,sizeof(net_siglen));
    write_n(sock,sig.data(),siglen);
    if (filebuf.size() > 0) write_n(sock,filebuf.data(),filebuf.size());

    cout << "[Client] Sent file + signature to attacker.\n";
    close(sock);
}

// ---------- main ----------
int main(){
    cout << "MITM HMAC demo (local). Choose role: 1=server 2=attacker 3=client\nEnter 1/2/3: ";
    int c=0; if (!(cin>>c)) return 0;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    if (c==1) run_server();
    else if (c==2) run_attacker();
    else if (c==3) run_client();
    else cout<<"Bad choice\n";
    return 0;
}
