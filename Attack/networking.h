#ifndef NETWORKING_H
#define NETWORKING_H

#include <string>
#include <cstdint>
#include <sys/types.h>

// Send a file to serverIP:port. Returns true on success.
bool send_file_with_header(const std::string &filename, const std::string &serverIP, int port);

// Receive a file on given port and save it as `save_as_prefix`. Blocks until one connection completes.
bool receive_file_with_header(const std::string &save_as_prefix, int port);

// Helper low-level read/write.
ssize_t read_n(int fd, void* buf, size_t n);
ssize_t write_n(int fd, const void* buf, size_t n);

#endif // NETWORKING_H
