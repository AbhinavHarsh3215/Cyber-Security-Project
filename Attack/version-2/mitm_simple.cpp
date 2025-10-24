// mitm_simple.cpp
// Simple local MITM demo (educational). Compile on Ubuntu/WSL:
// g++ -std=c++17 mitm_simple.cpp -o mitm_simple -pthread
// Run 3 terminals: choose 1=server, 2=attacker, 3=client.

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

const int ATTACKER_PORT = 8000; // client -> attacker
const int SERVER_PORT   = 9000; // attacker -> server
const string HOST = "127.0.0.1";

// --- tiny helpers to read/write exact bytes ---
ssize_t read_n(int fd, void *buf, size_t n) {
    char *p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r <= 0) return r;
        got += r;
    }
    return (ssize_t)got;
}
ssize_t write_n(int fd, const void *buf, size_t n) {
    const char *p = static_cast<const char*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t s = send(fd, p + sent, n - sent, 0);
        if (s <= 0) return s;
        sent += s;
    }
    return (ssize_t)sent;
}

// --- simple protocol helpers ---
uint16_t to_net16(uint16_t x) { return htons(x); }
uint16_t from_net16(uint16_t x) { return ntohs(x); }
uint64_t to_net64(uint64_t x) {
    uint32_t hi = htonl((uint32_t)(x >> 32));
    uint32_t lo = htonl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}
uint64_t from_net64(uint64_t x) {
    uint32_t hi = ntohl((uint32_t)(x >> 32));
    uint32_t lo = ntohl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}

// ---------------- Server ----------------
void run_server() {
    cout << "[Server] Listening on port " << SERVER_PORT << "...\n";
    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET; addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (bind(s, (sockaddr*)&addr, sizeof(addr)) != 0) { perror("bind"); close(s); return; }
    if (listen(s, 1) != 0) { perror("listen"); close(s); return; }

    int c = accept(s, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(s); return; }
    cout << "[Server] Connected (from attacker). Receiving file...\n";

    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Server] header error\n"; close(c); close(s); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 4096) { cerr<<"[Server] bad fname length\n"; close(c); close(s); return; }

    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Server] fname error\n"; close(c); close(s); return; }

    uint64_t net_clen;
    if (read_n(c, &net_clen, sizeof(net_clen)) != sizeof(net_clen)) { cerr<<"[Server] size hdr error\n"; close(c); close(s); return; }
    uint64_t clen = from_net64(net_clen);

    string save = "server_saved_" + to_string(time(nullptr)) + "_" + fname;
    ofstream out(save, ios::binary);
    cout << "[Server] Saving to: " << save << " (size " << clen << ")\n";

    const size_t BUF = 4096;
    vector<char> buf(BUF);
    uint64_t rem = clen;
    while (rem > 0) {
        size_t want = (size_t)min<uint64_t>(BUF, rem);
        ssize_t r = read_n(c, buf.data(), want);
        if (r <= 0) { cerr<<"[Server] read error\n"; break; }
        out.write(buf.data(), r);
        rem -= r;
    }
    out.close();
    cout << "[Server] Done.\n";
    close(c); close(s);
}

// ---------------- Attacker ----------------
void run_attacker() {
    cout << "[Attacker] Listening on port " << ATTACKER_PORT << " (client -> attacker -> server)\n";
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1; setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in aaddr{}; aaddr.sin_family = AF_INET; aaddr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &aaddr.sin_addr);
    if (bind(listenfd, (sockaddr*)&aaddr, sizeof(aaddr)) != 0) { perror("bind"); close(listenfd); return; }
    if (listen(listenfd, 1) != 0) { perror("listen"); close(listenfd); return; }

    int c = accept(listenfd, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(listenfd); return; }
    cout << "[Attacker] Client connected. Connecting to server...\n";

    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in saddr{}; saddr.sin_family = AF_INET; saddr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &saddr.sin_addr);
    if (connect(s, (sockaddr*)&saddr, sizeof(saddr)) != 0) { cerr << "[Attacker] cannot connect to server\n"; close(c); close(listenfd); return; }

    // Read header from client
    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Attacker] hdr error\n"; close(s); close(c); close(listenfd); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 4096) { cerr<<"[Attacker] bad fname len\n"; close(s); close(c); close(listenfd); return; }

    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Attacker] fname read error\n"; close(s); close(c); close(listenfd); return; }

    uint64_t net_clen;
    if (read_n(c, &net_clen, sizeof(net_clen)) != sizeof(net_clen)) { cerr<<"[Attacker] size hdr error\n"; close(s); close(c); close(listenfd); return; }
    uint64_t clen = from_net64(net_clen);

    // Prepare captured file name
    string captured_name = "attacker_captured_" + to_string(time(nullptr)) + "_" + fname;
    ofstream cap(captured_name, ios::binary);
    if (!cap) { cerr << "[Attacker] cannot create capture file\n"; close(s); close(c); close(listenfd); return; }

    // Forward header to server
    if (write_n(s, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen) ||
        write_n(s, fname.data(), fnlen) != (ssize_t)fnlen ||
        write_n(s, &net_clen, sizeof(net_clen)) != sizeof(net_clen)) {
        cerr << "[Attacker] forward header failed\n"; cap.close(); close(s); close(c); close(listenfd); return;
    }

    // Relay data: read from client, save locally, forward to server
    const size_t BUF = 4096;
    vector<char> buf(BUF);
    uint64_t rem = clen;
    while (rem > 0) {
        size_t want = (size_t)min<uint64_t>(BUF, rem);
        ssize_t r = read_n(c, buf.data(), want);
        if (r <= 0) { cerr<<"[Attacker] read content failed\n"; break; }
        cap.write(buf.data(), r);
        if (write_n(s, buf.data(), r) != r) { cerr<<"[Attacker] forward failed\n"; break; }
        rem -= r;
    }
    cap.close();

    // Print a short preview of what attacker captured
    ifstream capin(captured_name, ios::binary);
    if (capin) {
        string preview;
        preview.resize(200);
        capin.read(&preview[0], 200);
        size_t actually = (size_t)capin.gcount();
        preview.resize(actually);
        cout << "[Attacker] Preview of intercepted content:\n----\n" << preview << "\n----\n";
    } else {
        cout << "[Attacker] Could not open captured file for preview.\n";
    }

    close(s);
    close(c);
    close(listenfd);
}

// ---------------- Client ----------------
void run_client() {
    cout << "Enter a short message to put in the file (one line):\n> ";
    string line;
    getline(cin, line);
    if (line.size() == 0) getline(cin, line); // handle leftover newline

    string filename = "client_msg.txt";
    ofstream out(filename, ios::binary);
    out << line << "\n";
    out.close();
    cout << "[Client] Wrote: " << line << "  to " << filename << "\n";

    ifstream in(filename, ios::binary | ios::ate);
    if (!in) { cerr<<"[Client] cannot open file to send\n"; return; }
    size_t sz = (size_t)in.tellg();
    in.seekg(0);
    vector<char> data(sz);
    in.read(data.data(), sz);
    in.close();

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) != 0) { cerr << "[Client] connect failed (start attacker first)\n"; close(sock); return; }

    uint16_t fnlen = (uint16_t)filename.size();
    uint16_t net_fnlen = to_net16(fnlen);
    uint64_t net_clen = to_net64((uint64_t)sz);

    write_n(sock, &net_fnlen, sizeof(net_fnlen));
    write_n(sock, filename.data(), fnlen);
    write_n(sock, &net_clen, sizeof(net_clen));
    if (sz > 0) write_n(sock, data.data(), sz);

    cout << "[Client] Sent file to attacker.\n";
    close(sock);
}

// ---------------- Main ----------------
int main() {
    cout << "Simple MITM demo (local only). Choose role: 1=server, 2=attacker, 3=client\nEnter 1/2/3: ";
    int choice = 0;
    if (!(cin >> choice)) return 0;
    // flush leftover newline
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    if (choice == 1) run_server();
    else if (choice == 2) run_attacker();
    else if (choice == 3) run_client();
    else cout << "Invalid choice\n";
    return 0;
}
