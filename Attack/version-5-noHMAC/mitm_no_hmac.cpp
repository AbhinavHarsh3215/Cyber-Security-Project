// mitm_no_hmac.cpp
// Simple local MITM demo WITHOUT HMAC (educational).
// Compile:
//   g++ -std=c++17 mitm_no_hmac.cpp -o mitm_no_hmac -pthread
//
// Usage: open 3 terminals in WSL/Ubuntu: server, attacker, client.
//   - server listens on port 9000
//   - attacker listens on port 8000 (client connects here)
//   - client connects to attacker and sends filename+file
//
// Wire format:
// [uint16_t fname_len][fname][uint64_t file_len][file_bytes]

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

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

// --- helpers for exact reads/writes ---
ssize_t read_n(int fd, void *buf, size_t n) {
    char *p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r <= 0) return r;
        got += (size_t)r;
    }
    return (ssize_t)got;
}
ssize_t write_n(int fd, const void *buf, size_t n) {
    const char *p = static_cast<const char*>(buf);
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

// ---------- Server ----------
void run_server() {
    cout << "[Server] Listening on port " << SERVER_PORT << " (will accept one file)...\n";
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket"); return; }

    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (bind(ls, (sockaddr*)&addr, sizeof(addr)) != 0) { perror("bind"); close(ls); return; }
    if (listen(ls, 1) != 0) { perror("listen"); close(ls); return; }

    int c = accept(ls, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(ls); return; }
    cout << "[Server] Connected (from attacker). Receiving file...\n";

    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Server] header error\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 65535) { cerr<<"[Server] bad filename len\n"; close(c); close(ls); return; }

    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Server] fname read error\n"; close(c); close(ls); return; }

    uint64_t net_flen;
    if (read_n(c, &net_flen, sizeof(net_flen)) != sizeof(net_flen)) { cerr<<"[Server] filelen error\n"; close(c); close(ls); return; }
    uint64_t flen = ntohll(net_flen);

    vector<char> filebuf((size_t)flen);
    size_t off = 0;
    while (off < flen) {
        ssize_t r = read_n(c, filebuf.data() + off, (size_t)min<uint64_t>(4096, flen - off));
        if (r <= 0) { cerr<<"[Server] file read error\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    string save = "server_saved_" + to_string(time(nullptr)) + "_" + fname;
    ofstream out(save, ios::binary);
    out.write(filebuf.data(), filebuf.size());
    out.close();
    cout << "[Server] File saved as: " << save << " (size " << flen << " bytes)\n";

    close(c);
    close(ls);
}

// ---------- Attacker (proxy with edit option) ----------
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
    cout << "[Attacker] Client connected. Reading file from client...\n";

    // Read filename
    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Attacker] header error\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 65535) { cerr<<"[Attacker] bad fname len\n"; close(c); close(ls); return; }
    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Attacker] fname read error\n"; close(c); close(ls); return; }

    // Read file length
    uint64_t net_flen;
    if (read_n(c, &net_flen, sizeof(net_flen)) != sizeof(net_flen)) { cerr<<"[Attacker] filelen error\n"; close(c); close(ls); return; }
    uint64_t flen = ntohll(net_flen);

    // Read file bytes
    vector<char> filebuf((size_t)flen);
    size_t off = 0;
    while (off < flen) {
        ssize_t r = read_n(c, filebuf.data() + off, (size_t)min<uint64_t>(4096, flen - off));
        if (r <= 0) { cerr<<"[Attacker] file read error\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    // Save human-readable copy
    string capname = "attacker_captured_" + to_string(time(nullptr)) + "_" + fname;
    ofstream cap(capname, ios::binary);
    cap.write(filebuf.data(), filebuf.size());
    cap.close();
    cout << "[Attacker] Captured and saved as: " << capname << "\n";
    cout << "---- PREVIEW ----\n";
    string preview; preview.assign(filebuf.data(), min<size_t>(200, filebuf.size()));
    cout << preview << "\n-----------------\n";

    // Option: attacker edits content
    cout << "[Attacker] Do you want to (1) forward unchanged or (2) replace file content before forwarding? Enter 1 or 2: ";
    int choice = 1;
    if (!(cin >> choice)) choice = 1;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    if (choice == 2) {
        cout << "[Attacker] Enter new content (single line). This will replace file content:\n> ";
        string newmsg;
        getline(cin, newmsg);
        // replace filebuf
        filebuf.assign(newmsg.begin(), newmsg.end());
        // optional: add newline
        filebuf.push_back('\n');
        cout << "[Attacker] File content replaced. New preview:\n";
        cout << newmsg << "\n";
    } else {
        cout << "[Attacker] Forwarding unchanged.\n";
    }

    // Forward to real server
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); close(c); close(ls); return; }
    sockaddr_in srv{}; srv.sin_family = AF_INET; srv.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &srv.sin_addr);
    if (connect(sock, (sockaddr*)&srv, sizeof(srv)) != 0) {
        cerr << "[Attacker] cannot connect to server (is it running?)\n";
        close(sock); close(c); close(ls); return;
    }

    // Send header: fname_len, fname, file_len, file
    uint16_t net_send_fnlen = to_net16((uint16_t)fname.size());
    uint64_t net_send_flen = htonll((uint64_t)filebuf.size());

    if ( write_n(sock, &net_send_fnlen, sizeof(net_send_fnlen)) != sizeof(net_send_fnlen) ||
         write_n(sock, fname.data(), fname.size()) != (ssize_t)fname.size() ||
         write_n(sock, &net_send_flen, sizeof(net_send_flen)) != sizeof(net_send_flen) ) {
        cerr << "[Attacker] forward header failed\n";
        close(sock); close(c); close(ls); return;
    }

    // send file bytes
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
    cout << "Enter a short message to put in the file:\n> ";
    string line;
    getline(cin, line);
    if (line.size() == 0) getline(cin, line); // handle leftover newline

    string fname = "client_msg.txt";
    ofstream out(fname, ios::binary);
    out << line << "\n";
    out.close();
    cout << "[Client] Wrote '" << line << "' to " << fname << "\n";

    // read file bytes
    ifstream in(fname, ios::binary | ios::ate);
    if (!in) { cerr << "[Client] cannot open file\n"; return; }
    size_t sz = (size_t)in.tellg();
    in.seekg(0);
    vector<char> filebuf(sz);
    in.read(filebuf.data(), sz);
    in.close();

    // connect to attacker (proxy)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return; }
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) != 0) { cerr << "[Client] cannot connect to attacker (start attacker first)\n"; close(sock); return; }

    // send [fnlen][fname][flen][file]
    uint16_t fnlen = (uint16_t)fname.size();
    uint16_t net_fnlen = to_net16(fnlen);
    uint64_t net_flen = htonll((uint64_t)filebuf.size());

    write_n(sock, &net_fnlen, sizeof(net_fnlen));
    write_n(sock, fname.data(), fnlen);
    write_n(sock, &net_flen, sizeof(net_flen));
    if (filebuf.size() > 0) write_n(sock, filebuf.data(), filebuf.size());

    cout << "[Client] Sent file to attacker.\n";
    close(sock);
}

// ---------- main ----------
int main() {
    cout << "Simple MITM demo (no HMAC). Choose role: 1=server 2=attacker 3=client\nEnter 1/2/3: ";
    int choice = 0;
    if (!(cin >> choice)) return 0;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    if (choice == 1) run_server();
    else if (choice == 2) run_attacker();
    else if (choice == 3) run_client();
    else cout << "Invalid choice\n";

    return 0;
}
