// mitm_hmac_userkey_readable.cpp
// Local MITM demo with user-provided secret key and readable attacker capture.
// Compile: g++ -std=c++17 mitm_hmac_userkey_readable.cpp -o mitm_hmac_userkey_readable -lcrypto -pthread
// Run: open 3 terminals in WSL/Ubuntu: server, attacker, client.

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

// ---------- helpers ----------
ssize_t read_n(int fd, void* buf, size_t n) {
    char* p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r <= 0) return r;
        got += (size_t)r;
    }
    return (ssize_t)got;
}
ssize_t write_n(int fd, const void* buf, size_t n) {
    const char* p = static_cast<const char*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t s = send(fd, p + sent, n - sent, 0);
        if (s <= 0) return s;
        sent += (size_t)s;
    }
    return (ssize_t)sent;
}

uint16_t to_net16(uint16_t x){ return htons(x); }
uint16_t from_net16(uint16_t x){ return ntohs(x); }

uint64_t htonll(uint64_t x) {
    uint32_t hi = htonl((uint32_t)(x >> 32));
    uint32_t lo = htonl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}
uint64_t ntohll(uint64_t x) {
    uint32_t hi = ntohl((uint32_t)(x >> 32));
    uint32_t lo = ntohl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}

// HMAC-SHA256 using OpenSSL
vector<unsigned char> compute_hmac_sha256(const string &key,
                                          const unsigned char* data, size_t datalen) {
    unsigned int len = EVP_MAX_MD_SIZE;
    vector<unsigned char> out(len);
    unsigned char* res = HMAC(EVP_sha256(),
                             reinterpret_cast<const unsigned char*>(key.data()),
                             (int)key.size(),
                             data, datalen, out.data(), &len);
    (void)res;
    out.resize(len);
    return out;
}
bool verify_hmac(const vector<unsigned char>& a, const vector<unsigned char>& b) {
    if (a.size() != b.size()) return false;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

// ---------- Server ----------
void run_server() {
    cout << "Enter secret key (must match client): ";
    string key; getline(cin, key);

    cout << "[Server] Listening on port " << SERVER_PORT << "...\n";
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket"); return; }

    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (bind(ls, (sockaddr*)&addr, sizeof(addr)) != 0) { perror("bind"); close(ls); return; }
    if (listen(ls, 1) != 0) { perror("listen"); close(ls); return; }

    int c = accept(ls, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(ls); return; }
    cout << "[Server] Connected (from attacker). Reading message...\n";

    // Protocol: [uint16 fname_len][fname][uint64 file_len][uint16 sig_len][sig][file]
    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Server] hdr err\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 65535) { cerr << "[Server] bad filename len\n"; close(c); close(ls); return; }
    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Server] fname read err\n"; close(c); close(ls); return; }

    uint64_t net_flen;
    if (read_n(c, &net_flen, sizeof(net_flen)) != sizeof(net_flen)) { cerr<<"[Server] filelen err\n"; close(c); close(ls); return; }
    uint64_t flen = ntohll(net_flen);

    uint16_t net_siglen;
    if (read_n(c, &net_siglen, sizeof(net_siglen)) != sizeof(net_siglen)) { cerr<<"[Server] siglen err\n"; close(c); close(ls); return; }
    uint16_t siglen = from_net16(net_siglen);
    vector<unsigned char> sig(siglen);
    if (siglen > 0 && read_n(c, sig.data(), siglen) != siglen) { cerr<<"[Server] sig read err\n"; close(c); close(ls); return; }

    vector<unsigned char> filebuf((size_t)flen);
    size_t off = 0;
    while (off < flen) {
        ssize_t r = read_n(c, filebuf.data() + off, (size_t)min<uint64_t>(4096, flen - off));
        if (r <= 0) { cerr << "[Server] file read err\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    // verify HMAC
    vector<unsigned char> mysig = compute_hmac_sha256(key, filebuf.data(), filebuf.size());
    if (verify_hmac(mysig, sig)) {
        cout << "[Server] HMAC OK — saving file.\n";
        string save = "server_saved_" + to_string(time(nullptr)) + "_" + fname;
        ofstream out(save, ios::binary);
        out.write((char*)filebuf.data(), filebuf.size());
        out.close();
        cout << "[Server] Saved as: " << save << "\n";
    } else {
        cout << "[Server] HMAC FAILED — rejecting file.\n";
    }

    close(c);
    close(ls);
}

// ---------- Attacker (readable capture + forward) ----------
void run_attacker() {
    cout << "[Attacker] Listening on port " << ATTACKER_PORT << " ...\n";
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket"); return; }
    int opt = 1; setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &a.sin_addr);
    if (bind(ls, (sockaddr*)&a, sizeof(a)) != 0) { perror("bind"); close(ls); return; }
    if (listen(ls, 1) != 0) { perror("listen"); close(ls); return; }

    int c = accept(ls, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(ls); return; }
    cout << "[Attacker] Client connected. Reading header...\n";

    // Read header fields
    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Attacker] hdr err\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 65535) { cerr << "[Attacker] bad fname len\n"; close(c); close(ls); return; }
    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Attacker] fname read err\n"; close(c); close(ls); return; }

    uint64_t net_flen;
    if (read_n(c, &net_flen, sizeof(net_flen)) != sizeof(net_flen)) { cerr<<"[Attacker] filelen err\n"; close(c); close(ls); return; }
    uint64_t flen = ntohll(net_flen);

    uint16_t net_siglen;
    if (read_n(c, &net_siglen, sizeof(net_siglen)) != sizeof(net_siglen)) { cerr<<"[Attacker] siglen err\n"; close(c); close(ls); return; }
    uint16_t siglen = from_net16(net_siglen);
    vector<unsigned char> sig(siglen);
    if (siglen > 0 && read_n(c, sig.data(), siglen) != siglen) { cerr<<"[Attacker] sig read err\n"; close(c); close(ls); return; }

    // Read file bytes
    vector<unsigned char> filebuf((size_t)flen);
    size_t off = 0;
    while (off < flen) {
        ssize_t r = read_n(c, filebuf.data() + off, (size_t)min<uint64_t>(4096, flen - off));
        if (r <= 0) { cerr<<"[Attacker] file read err\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    // Save only the file contents to a readable file (timestamped)
    string captured_name = "attacker_captured_" + to_string(time(nullptr)) + "_" + fname;
    ofstream cap(captured_name, ios::binary);
    if (!cap) {
        cerr << "[Attacker] cannot create " << captured_name << "\n";
    } else {
        cap.write((char*)filebuf.data(), filebuf.size());
        cap.close();
        cout << "[Attacker] Saved captured file as: " << captured_name << "\n";
        // Print preview
        size_t preview_len = min<size_t>(200, filebuf.size());
        string preview; preview.assign((char*)filebuf.data(), preview_len);
        cout << "---- ATTACKER PREVIEW ----\n" << preview << "\n--------------------------\n";
    }

    // Ask attacker if they want to tamper (presentation option)
    cout << "[Attacker] Forward unchanged (1) or tamper (2)? Enter 1 or 2: ";
    int choice = 1; if (!(cin >> choice)) choice = 1;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
    if (choice == 2) {
        string tam = "\n--TAMPERED BY ATTACKER--\n";
        size_t old = filebuf.size();
        filebuf.resize(old + tam.size());
        memcpy(filebuf.data() + old, tam.data(), tam.size());
        cout << "[Attacker] File tampered (appended " << tam.size() << " bytes).\n";
    }

    // Now forward the original-style wire to server (but if tampered, update file length)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); close(c); close(ls); return; }
    sockaddr_in srv{}; srv.sin_family = AF_INET; srv.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &srv.sin_addr);
    if (connect(sock, (sockaddr*)&srv, sizeof(srv)) != 0) {
        cerr << "[Attacker] cannot connect to server (is it running?)\n";
        close(sock); close(c); close(ls); return;
    }

    // Recompute header fields to send:
    uint16_t send_fnlen = fnlen;
    uint16_t net_send_fnlen = to_net16(send_fnlen);
    uint64_t send_flen = filebuf.size();
    uint64_t net_send_flen = htonll(send_flen);
    uint16_t net_siglen_send = to_net16(siglen);

    // Send: fnlen, fname, filelen, siglen, sig, file
    if (write_n(sock, &net_send_fnlen, sizeof(net_send_fnlen)) != sizeof(net_send_fnlen) ||
        write_n(sock, fname.data(), send_fnlen) != (ssize_t)send_fnlen ||
        write_n(sock, &net_send_flen, sizeof(net_send_flen)) != sizeof(net_send_flen) ||
        write_n(sock, &net_siglen_send, sizeof(net_siglen_send)) != sizeof(net_siglen_send) ||
        (siglen > 0 && write_n(sock, sig.data(), siglen) != (ssize_t)siglen)) {
        cerr << "[Attacker] forward header failed\n";
        close(sock); close(c); close(ls); return;
    }

    // Forward file bytes (if tampered this will differ from original length; sig is original)
    size_t sent = 0;
    while (sent < filebuf.size()) {
        size_t chunk = min<size_t>(4096, filebuf.size() - sent);
        if (write_n(sock, filebuf.data() + sent, chunk) != (ssize_t)chunk) {
            cerr << "[Attacker] forward data failed\n"; break;
        }
        sent += chunk;
    }

    cout << "[Attacker] Forwarded to server. Done.\n";

    close(sock);
    close(c);
    close(ls);
}

// ---------- Client ----------
void run_client() {
    cout << "Enter secret key (must match server): ";
    string key; getline(cin, key);

    cout << "Enter a short message to send:\n> ";
    string msg; getline(cin, msg);

    string fname = "client_msg.txt";
    ofstream out(fname, ios::binary);
    out << msg << "\n";
    out.close();

    // read file bytes
    ifstream in(fname, ios::binary | ios::ate);
    if (!in) { cerr << "[Client] cannot open file\n"; return; }
    size_t sz = (size_t)in.tellg();
    in.seekg(0);
    vector<unsigned char> filebuf(sz);
    in.read((char*)filebuf.data(), sz);
    in.close();

    // compute HMAC
    vector<unsigned char> sig = compute_hmac_sha256(key, filebuf.data(), filebuf.size());
    cout << "[Client] Computed HMAC-SHA256 (" << sig.size() << " bytes).\n";

    // connect to attacker (proxy)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return; }
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) != 0) { cerr << "[Client] cannot connect to attacker\n"; close(sock); return; }

    // send [fnlen][fname][flen][siglen][sig][file]
    uint16_t fnlen = (uint16_t)fname.size();
    uint16_t net_fnlen = to_net16(fnlen);
    uint64_t net_flen = htonll((uint64_t)filebuf.size());
    uint16_t siglen = (uint16_t)sig.size();
    uint16_t net_siglen = to_net16(siglen);

    write_n(sock, &net_fnlen, sizeof(net_fnlen));
    write_n(sock, fname.data(), fnlen);
    write_n(sock, &net_flen, sizeof(net_flen));
    write_n(sock, &net_siglen, sizeof(net_siglen));
    if (siglen > 0) write_n(sock, sig.data(), siglen);
    if (filebuf.size() > 0) write_n(sock, filebuf.data(), filebuf.size());

    cout << "[Client] Sent file + HMAC.\n";
    close(sock);
}

// ---------- main ----------
int main() {
    cout << "MITM HMAC demo (readable attacker capture). Choose role: 1=server 2=attacker 3=client\nEnter 1/2/3: ";
    int c = 0; if (!(cin >> c)) return 0;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    if (c == 1) run_server();
    else if (c == 2) run_attacker();
    else if (c == 3) run_client();
    else cout << "Invalid choice\n";

    return 0;
}


//g++ -std=c++17 mitm_hmac_userkey_readable.cpp -o mitm_hmac_userkey_readable -lcrypto -pthread

//  cd "/mnt/c/Users/Abhinav Harsh/Downloads/Cyber-Sec_latest/VER-I/Attack/version-4"

// liteture , methadologies , inspiration , problem statement .  

//for the second review 

// in order to achieve confidentialy we need to implement AES encryption (or SSL / TLS ) 
// feature that need to be added is the attacker can see message using any key (decryption)