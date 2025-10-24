// networking.cpp
#include "networking.h"
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netinet/in.h>

#include <fstream>
#include <iostream>
#include <vector>
#include <cstring>
#include <chrono>
#include <ctime>

// ----------------- low-level helpers -----------------
ssize_t read_n(int fd, void* buf, size_t n) {
    char* p = static_cast<char*>(buf);
    size_t total = 0;
    while (total < n) {
        ssize_t r = recv(fd, p + total, n - total, 0);
        if (r == 0) return 0; // remote closed
        if (r < 0) return -1; // error
        total += (size_t)r;
    }
    return (ssize_t)total;
}

ssize_t write_n(int fd, const void* buf, size_t n) {
    const char* p = static_cast<const char*>(buf);
    size_t total = 0;
    while (total < n) {
        ssize_t s = send(fd, p + total, n - total, 0);
        if (s <= 0) return -1;
        total += (size_t)s;
    }
    return (ssize_t)total;
}

// ----------------- protocol helpers -----------------
// We'll send:
// [8 bytes filesize - network order uint64_t]
// [2 bytes filename length - network order uint16_t]
// [filename bytes]
// [file bytes...]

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

// ----------------- send_file_with_header -----------------
bool send_file_with_header(const std::string &filename, const std::string &serverIP, int port) {
    std::ifstream in(filename, std::ios::binary | std::ios::ate);
    if (!in) { std::cerr << "[send] cannot open file: " << filename << "\n"; return false; }
    std::streamsize size = in.tellg();
    in.seekg(0, std::ios::beg);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return false; }

    sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port = htons(port);
    if (inet_pton(AF_INET, serverIP.c_str(), &srv.sin_addr) != 1) {
        std::cerr << "[send] invalid server IP: " << serverIP << "\n"; close(sock); return false;
    }

    if (connect(sock, (sockaddr*)&srv, sizeof(srv)) < 0) { perror("connect"); close(sock); return false; }

    // header
    uint64_t net_size = htonll((uint64_t)size);
    uint16_t fname_len = (uint16_t)filename.size();
    uint16_t net_fname_len = htons(fname_len);

    if (write_n(sock, &net_size, sizeof(net_size)) != sizeof(net_size)) { std::cerr << "[send] header size send error\n"; close(sock); return false; }
    if (write_n(sock, &net_fname_len, sizeof(net_fname_len)) != sizeof(net_fname_len)) { std::cerr << "[send] header fname len send error\n"; close(sock); return false; }
    if (write_n(sock, filename.data(), fname_len) != (ssize_t)fname_len) { std::cerr << "[send] header fname send error\n"; close(sock); return false; }

    // send file in chunks
    const size_t BUF = 4096;
    std::vector<char> buffer(BUF);
    std::streamsize remaining = size;
    while (remaining > 0) {
        std::streamsize toread = std::min<std::streamsize>(BUF, remaining);
        if (!in.read(buffer.data(), toread)) { std::cerr << "[send] file read error\n"; close(sock); return false; }
        if (write_n(sock, buffer.data(), (size_t)toread) != toread) { std::cerr << "[send] socket write error\n"; close(sock); return false; }
        remaining -= toread;
    }

    close(sock);
    in.close();
    return true;
}

// ----------------- receive_file_with_header -----------------
// save_as_prefix: we'll create "<save_as_prefix>_<timestamp>_<origfilename>"
bool receive_file_with_header(const std::string &save_as_prefix, int port) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return false; }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = htonl(INADDR_ANY);
    srv.sin_port = htons(port);

    if (bind(listen_fd, (sockaddr*)&srv, sizeof(srv)) < 0) { perror("bind"); close(listen_fd); return false; }
    if (listen(listen_fd, 1) < 0) { perror("listen"); close(listen_fd); return false; }

    std::cout << "[recv] Listening on 0.0.0.0:" << port << " ...\n";
    sockaddr_in cli{};
    socklen_t clilen = sizeof(cli);
    int client_fd = accept(listen_fd, (sockaddr*)&cli, &clilen);
    if (client_fd < 0) { perror("accept"); close(listen_fd); return false; }

    // read header
    uint64_t net_size;
    if (read_n(client_fd, &net_size, sizeof(net_size)) != sizeof(net_size)) { std::cerr << "[recv] failed to read filesize\n"; close(client_fd); close(listen_fd); return false; }
    uint64_t filesize = ntohll(net_size);

    uint16_t net_fname_len;
    if (read_n(client_fd, &net_fname_len, sizeof(net_fname_len)) != sizeof(net_fname_len)) { std::cerr << "[recv] failed to read fname len\n"; close(client_fd); close(listen_fd); return false; }
    uint16_t fname_len = ntohs(net_fname_len);

    if (fname_len == 0 || fname_len > 4096) { std::cerr << "[recv] suspicious filename length\n"; close(client_fd); close(listen_fd); return false; }
    std::string orig_fname;
    orig_fname.resize(fname_len);
    if (read_n(client_fd, &orig_fname[0], fname_len) != (ssize_t)fname_len) { std::cerr << "[recv] failed read filename\n"; close(client_fd); close(listen_fd); return false; }

    // build save name
    std::time_t t = std::time(nullptr);
    char tsbuf[32]; strftime(tsbuf, sizeof(tsbuf), "%Y%m%d%H%M%S", std::localtime(&t));
    std::string save_name = save_as_prefix + "_" + tsbuf + "_" + orig_fname;

    std::ofstream out(save_name, std::ios::binary);
    if (!out) { std::cerr << "[recv] cannot open save file: " << save_name << "\n"; close(client_fd); close(listen_fd); return false; }

    std::cout << "[recv] Receiving '" << orig_fname << "' (" << filesize << " bytes). Saving as: " << save_name << "\n";

    const size_t BUF = 4096;
    std::vector<char> buffer(BUF);
    uint64_t remaining = filesize;
    while (remaining > 0) {
        size_t want = (size_t)std::min<uint64_t>(BUF, remaining);
        ssize_t r = read_n(client_fd, buffer.data(), want);
        if (r <= 0) { std::cerr << "[recv] read error during file body\n"; out.close(); close(client_fd); close(listen_fd); return false; }
        out.write(buffer.data(), r);
        remaining -= (uint64_t)r;
    }

    out.close();
    close(client_fd);
    close(listen_fd);
    std::cout << "[recv] File receive complete.\n";
    return true;
}
