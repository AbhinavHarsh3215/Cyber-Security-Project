// mitm_demo.cpp
// Build in WSL: g++ -std=c++17 mitm_demo.cpp networking.cpp -o mitm_demo -pthread

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <ctime>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "networking.h"

constexpr int ATTACKER_PORT = 8000;
constexpr int SERVER_PORT   = 9000;
const std::string LOCALHOST = "127.0.0.1";

static uint64_t htonll(uint64_t x) {
    uint32_t hi = htonl((uint32_t)(x >> 32));
    uint32_t lo = htonl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}
static uint64_t ntohll(uint64_t x) {
    uint32_t hi = ntohl((uint32_t)(x >> 32));
    uint32_t lo = ntohl((uint32_t)(x & 0xffffffffu));
    return ((uint64_t)lo << 32) | hi;
}

// Helper that relays bytes from client_fd to server_fd while saving a local copy.
// Returns true on success.
bool relay_and_capture(int client_fd, int server_fd, const std::string &filename, uint64_t filesize) {
    // Create capture file (timestamped)
    char tsbuf[32]; time_t t = time(nullptr); strftime(tsbuf, sizeof(tsbuf), "%Y%m%d%H%M%S", std::localtime(&t));
    std::string capture_name = std::string("attacker_captured_") + tsbuf + "_" + filename;
    std::ofstream fout(capture_name, std::ios::binary);
    if (!fout) {
        std::cerr << "[Attacker] cannot create capture file: " << capture_name << "\n";
        return false;
    }

    const size_t BUF = 4096;
    std::vector<char> buffer(BUF);
    uint64_t remaining = filesize;

    while (remaining > 0) {
        size_t want = (size_t)std::min<uint64_t>(BUF, remaining);
        ssize_t r = read_n(client_fd, buffer.data(), want);
        if (r <= 0) { std::cerr << "[Attacker] read from client failed or connection closed\n"; fout.close(); return false; }
        // write to capture file
        fout.write(buffer.data(), r);
        if (!fout) { std::cerr << "[Attacker] write to capture file failed\n"; fout.close(); return false; }
        // forward to server
        if (write_n(server_fd, buffer.data(), r) != r) { std::cerr << "[Attacker] forward to server failed\n"; fout.close(); return false; }
        remaining -= (uint64_t)r;
    }

    fout.close();
    std::cout << "[Attacker] Capture complete: " << capture_name << "\n";
    return true;
}

void run_server() {
    std::cout << "[Server] Starting. Listening for attacker on port " << SERVER_PORT << "\n";
    if (!receive_file_with_header("server_received", SERVER_PORT)) {
        std::cerr << "[Server] receive failed\n";
    }
}

void run_attacker() {
    std::cout << "[Attacker] Proxy starting on " << LOCALHOST << ":" << ATTACKER_PORT << " -> server " << LOCALHOST << ":" << SERVER_PORT << "\n";

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return; }
    int opt = 1; setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, LOCALHOST.c_str(), &bind_addr.sin_addr);

    if (bind(listen_fd, (sockaddr*)&bind_addr, sizeof(bind_addr)) < 0) { perror("bind"); close(listen_fd); return; }
    if (listen(listen_fd, 1) < 0) { perror("listen"); close(listen_fd); return; }

    std::cout << "[Attacker] Waiting for client...\n";
    sockaddr_in cli{}; socklen_t clilen = sizeof(cli);
    int client_fd = accept(listen_fd, (sockaddr*)&cli, &clilen);
    if (client_fd < 0) { perror("accept"); close(listen_fd); return; }
    std::cout << "[Attacker] Client connected.\n";

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); close(client_fd); close(listen_fd); return; }
    sockaddr_in srv{}; srv.sin_family = AF_INET; srv.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, LOCALHOST.c_str(), &srv.sin_addr);
    if (connect(server_fd, (sockaddr*)&srv, sizeof(srv)) < 0) { perror("connect to server"); close(server_fd); close(client_fd); close(listen_fd); return; }
    std::cout << "[Attacker] Connected to server.\n";

    // Read header from client
    uint64_t net_filesz = 0;
    if (read_n(client_fd, &net_filesz, sizeof(net_filesz)) != sizeof(net_filesz)) {
        std::cerr << "[Attacker] failed to read filesize\n";
        close(server_fd); close(client_fd); close(listen_fd);
        return;
    }
    uint64_t filesize = ntohll(net_filesz);

    uint16_t net_fname_len = 0;
    if (read_n(client_fd, &net_fname_len, sizeof(net_fname_len)) != sizeof(net_fname_len)) {
        std::cerr << "[Attacker] failed to read filename length\n";
        close(server_fd); close(client_fd); close(listen_fd);
        return;
    }
    uint16_t fname_len = ntohs(net_fname_len);
    if (fname_len == 0 || fname_len > 65535) {
        std::cerr << "[Attacker] suspicious filename length\n";
        close(server_fd); close(client_fd); close(listen_fd);
        return;
    }

    std::string filename; filename.resize(fname_len);
    if (read_n(client_fd, &filename[0], fname_len) != (ssize_t)fname_len) {
        std::cerr << "[Attacker] failed to read filename\n";
        close(server_fd); close(client_fd); close(listen_fd);
        return;
    }

    // forward header to server
    if (write_n(server_fd, &net_filesz, sizeof(net_filesz)) != sizeof(net_filesz) ||
        write_n(server_fd, &net_fname_len, sizeof(net_fname_len)) != sizeof(net_fname_len) ||
        write_n(server_fd, filename.data(), fname_len) != (ssize_t)fname_len) {
        std::cerr << "[Attacker] failed to forward header to server\n";
        close(server_fd); close(client_fd); close(listen_fd);
        return;
    }

    // Relay data with capture
    bool ok = relay_and_capture(client_fd, server_fd, filename, filesize);
    if (!ok) std::cerr << "[Attacker] relay/capture failed\n";

    close(server_fd);
    close(client_fd);
    close(listen_fd);
}

void run_client() {
    std::string fname = "client_file_to_send.txt";
    std::ofstream out(fname, std::ios::binary);
    out << "Sample file for MITM demo\nTime: " << time(nullptr) << "\n";
    out.close();
    std::cout << "[Client] Sending '" << fname << "' to " << LOCALHOST << ":" << ATTACKER_PORT << "\n";
    if (send_file_with_header(fname, LOCALHOST, ATTACKER_PORT)) std::cout << "[Client] File sent OK\n";
    else std::cerr << "[Client] File send failed\n";
}

int main() {
    std::cout << "Local MITM demo (Ubuntu/WSL)\nChoose role:\n 1) server\n 2) attacker\n 3) client\nEnter 1/2/3: ";
    int c=0; if (!(std::cin >> c)) return 0;
    if (c==1) run_server();
    else if (c==2) run_attacker();
    else if (c==3) run_client();
    else std::cout << "Invalid choice\n";
    return 0;
}
