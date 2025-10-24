// mitm_aes_gcm.cpp
// MITM demo with AES-256-GCM confidentiality + authentication.
// Attacker may attempt to decrypt by entering a key.
// cd "/mnt/c/Users/Abhinav Harsh/Downloads/Cyber-Sec_latest/VER-I/Attack/version-6-final"
// Compile: g++ -std=c++17 mitm_aes_gcm.cpp -o mitm_aes_gcm -lcrypto -pthread
//   ./mitm_aes_gcm
// Usage: open 3 terminals: server, attacker, client.
//   server listens on 9000, attacker on 8000, client connects to attacker.
// Wire format:
// [uint16 fname_len][fname]
// [uint16 iv_len][iv]         // 12
// [uint16 tag_len][tag]       // 16
// [uint64 ct_len][ciphertext]

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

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

// --- I/O helpers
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

// --- Crypto helpers (AES-256-GCM)
bool derive_key_from_passphrase(const string &pass, vector<unsigned char> &key_out) {
    // Simple demo: key = SHA256(passphrase)
    key_out.resize(32);
    if (!SHA256(reinterpret_cast<const unsigned char*>(pass.data()), pass.size(), key_out.data())) return false;
    return true;
}

bool aes_gcm_encrypt(
    const vector<unsigned char>& key,
    const vector<unsigned char>& plaintext,
    vector<unsigned char>& iv_out,    // 12 bytes
    vector<unsigned char>& tag_out,   // 16 bytes
    vector<unsigned char>& cipher_out)
{
    const int IV_LEN = 12;
    const int TAG_LEN = 16;

    iv_out.resize(IV_LEN);
    if (1 != RAND_bytes(iv_out.data(), IV_LEN)) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) { EVP_CIPHER_CTX_free(ctx); return false; }
    if (1 != EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv_out.data())) { EVP_CIPHER_CTX_free(ctx); return false; }

    cipher_out.resize(plaintext.size());
    int outlen = 0;
    if (1 != EVP_EncryptUpdate(ctx, cipher_out.data(), &outlen, plaintext.data(), (int)plaintext.size())) { EVP_CIPHER_CTX_free(ctx); return false; }
    int ciphertext_len = outlen;

    if (1 != EVP_EncryptFinal_ex(ctx, cipher_out.data() + outlen, &outlen)) { EVP_CIPHER_CTX_free(ctx); return false; }
    ciphertext_len += outlen;
    cipher_out.resize(ciphertext_len);

    tag_out.resize(TAG_LEN);
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag_out.data())) { EVP_CIPHER_CTX_free(ctx); return false; }

    EVP_CIPHER_CTX_free(ctx);
    return true;
}

bool aes_gcm_decrypt(
    const vector<unsigned char>& key,
    const vector<unsigned char>& iv,
    const vector<unsigned char>& tag,
    const vector<unsigned char>& cipher,
    vector<unsigned char>& plain_out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)) { EVP_CIPHER_CTX_free(ctx); return false; }
    if (1 != EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data())) { EVP_CIPHER_CTX_free(ctx); return false; }

    plain_out.resize(cipher.size());
    int outlen = 0;
    if (1 != EVP_DecryptUpdate(ctx, plain_out.data(), &outlen, cipher.data(), (int)cipher.size())) { EVP_CIPHER_CTX_free(ctx); return false; }
    int plain_len = outlen;

    // set expected tag
    if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag.size(), (void*)tag.data())) { EVP_CIPHER_CTX_free(ctx); return false; }

    if (1 != EVP_DecryptFinal_ex(ctx, plain_out.data() + outlen, &outlen)) {
        // authentication failed
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    plain_len += outlen;
    plain_out.resize(plain_len);
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

// ---------- Server ----------
void run_server() {
    cout << "Enter secret passphrase (must match client): ";
    string pass; getline(cin, pass);
    vector<unsigned char> key;
    if (!derive_key_from_passphrase(pass, key)) { cerr<<"[Server] key derivation failed\n"; return; }

    cout << "[Server] Listening on port " << SERVER_PORT << "...\n";
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket"); return; }

    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (bind(ls, (sockaddr*)&addr, sizeof(addr)) != 0) { perror("bind"); close(ls); return; }
    if (listen(ls, 1) != 0) { perror("listen"); close(ls); return; }

    int c = accept(ls, nullptr, nullptr);
    if (c < 0) { perror("accept"); close(ls); return; }
    cout << "[Server] Connected (from attacker). Reading encrypted message...\n";

    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Server] hdr err\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    if (fnlen == 0 || fnlen > 65535) { cerr << "[Server] bad filename len\n"; close(c); close(ls); return; }
    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Server] fname read err\n"; close(c); close(ls); return; }

    uint16_t net_ivlen; if (read_n(c, &net_ivlen, sizeof(net_ivlen)) != sizeof(net_ivlen)) { cerr<<"[Server] ivlen err\n"; close(c); close(ls); return; }
    uint16_t ivlen = from_net16(net_ivlen);
    vector<unsigned char> iv(ivlen);
    if (read_n(c, iv.data(), ivlen) != (ssize_t)ivlen) { cerr<<"[Server] iv read err\n"; close(c); close(ls); return; }

    uint16_t net_taglen; if (read_n(c, &net_taglen, sizeof(net_taglen)) != sizeof(net_taglen)) { cerr<<"[Server] taglen err\n"; close(c); close(ls); return; }
    uint16_t taglen = from_net16(net_taglen);
    vector<unsigned char> tag(taglen);
    if (read_n(c, tag.data(), taglen) != (ssize_t)taglen) { cerr<<"[Server] tag read err\n"; close(c); close(ls); return; }

    uint64_t net_ctlen; if (read_n(c, &net_ctlen, sizeof(net_ctlen)) != sizeof(net_ctlen)) { cerr<<"[Server] ctlen err\n"; close(c); close(ls); return; }
    uint64_t ctlen = ntohll(net_ctlen);
    vector<unsigned char> cipher((size_t)ctlen);
    size_t off = 0;
    while (off < ctlen) {
        ssize_t r = read_n(c, cipher.data()+off, (size_t)min<uint64_t>(4096, ctlen-off));
        if (r <= 0) { cerr<<"[Server] cipher read err\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    // Attempt to decrypt
    vector<unsigned char> plain;
    if (!aes_gcm_decrypt(key, iv, tag, cipher, plain)) {
        cout << "[Server] Decryption/authentication FAILED — possible tampering or wrong key.\n";
    } else {
        string save = "server_saved_" + to_string(time(nullptr)) + "_" + fname;
        ofstream out(save, ios::binary);
        out.write((char*)plain.data(), plain.size());
        out.close();
        cout << "[Server] Decryption OK — saved as: " << save << " (size " << plain.size() << " bytes)\n";
    }

    close(c);
    close(ls);
}

// ---------- Attacker ----------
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
    cout << "[Attacker] Client connected. Reading encrypted header...\n";

    // Read header fields similarly to server
    uint16_t net_fnlen;
    if (read_n(c, &net_fnlen, sizeof(net_fnlen)) != sizeof(net_fnlen)) { cerr<<"[Attacker] hdr err\n"; close(c); close(ls); return; }
    uint16_t fnlen = from_net16(net_fnlen);
    string fname(fnlen, '\0');
    if (read_n(c, &fname[0], fnlen) != (ssize_t)fnlen) { cerr<<"[Attacker] fname read err\n"; close(c); close(ls); return; }

    uint16_t net_ivlen; if (read_n(c, &net_ivlen, sizeof(net_ivlen)) != sizeof(net_ivlen)) { cerr<<"[Attacker] ivlen err\n"; close(c); close(ls); return; }
    uint16_t ivlen = from_net16(net_ivlen);
    vector<unsigned char> iv(ivlen);
    if (read_n(c, iv.data(), ivlen) != (ssize_t)ivlen) { cerr<<"[Attacker] iv read err\n"; close(c); close(ls); return; }

    uint16_t net_taglen; if (read_n(c, &net_taglen, sizeof(net_taglen)) != sizeof(net_taglen)) { cerr<<"[Attacker] taglen err\n"; close(c); close(ls); return; }
    uint16_t taglen = from_net16(net_taglen);
    vector<unsigned char> tag(taglen);
    if (read_n(c, tag.data(), taglen) != (ssize_t)taglen) { cerr<<"[Attacker] tag read err\n"; close(c); close(ls); return; }

    uint64_t net_ctlen; if (read_n(c, &net_ctlen, sizeof(net_ctlen)) != sizeof(net_ctlen)) { cerr<<"[Attacker] ctlen err\n"; close(c); close(ls); return; }
    uint64_t ctlen = ntohll(net_ctlen);
    vector<unsigned char> cipher((size_t)ctlen);
    size_t off = 0;
    while (off < ctlen) {
        ssize_t r = read_n(c, cipher.data()+off, (size_t)min<uint64_t>(4096, ctlen-off));
        if (r <= 0) { cerr<<"[Attacker] cipher read err\n"; close(c); close(ls); return; }
        off += (size_t)r;
    }

    // Save captured ciphertext (so file on disk shows attacker captured blob)
    string capname = "attacker_captured_" + to_string(time(nullptr)) + "_" + fname + ".bin";
    ofstream cap(capname, ios::binary);
    // save iv|tag|cipher to file to allow attacker offline attempts
    cap.write((char*)iv.data(), iv.size());
    cap.write((char*)tag.data(), tag.size());
    cap.write((char*)cipher.data(), cipher.size());
    cap.close();
    cout << "[Attacker] Saved captured ciphertext as: " << capname << "\n";

    // Show small preview (hex) of start of ciphertext
    auto hex_preview = [&](const vector<unsigned char>& v, size_t n){
        string s; char buf[3];
        for (size_t i=0;i<min(n, v.size());++i){ snprintf(buf,3,"%02x", v[i]); s += buf; if (i%2) s += ' '; }
        return s;
    };
    cout << "IV (hex): " << hex_preview(iv, iv.size()) << "\n";
    cout << "TAG(hex): " << hex_preview(tag, tag.size()) << "\n";
    cout << "CIPH (hex preview): " << hex_preview(cipher, min<size_t>(64, cipher.size())) << "\n";

    // Attacker may attempt to decrypt by providing a passphrase
    cout << "[Attacker] Do you want to attempt decryption? (y/N): ";
    string ans; getline(cin, ans);
    if (ans == "y" || ans == "Y") {
        cout << "Enter passphrase to try: ";
        string pass; getline(cin, pass);
        vector<unsigned char> trial_key;
        if (!derive_key_from_passphrase(pass, trial_key)) { cerr<<"[Attacker] key derivation failed\n"; }
        else {
            vector<unsigned char> plain;
            if (aes_gcm_decrypt(trial_key, iv, tag, cipher, plain)) {
                cout << "[Attacker] Decryption SUCCESS. Plaintext preview:\n";
                string p; p.assign((char*)plain.data(), min<size_t>(200, plain.size()));
                cout << p << "\n";
            } else {
                cout << "[Attacker] Decryption FAILED (wrong key or tampered ciphertext).\n";
            }
        }
    } else {
        cout << "[Attacker] Skipping decryption attempt.\n";
    }

    // Attacker may tamper: either modify ciphertext (will break auth) or replace plaintext by
    // choosing a new plaintext and re-encrypting (the attacker does NOT know client key so cannot produce valid tag).
    cout << "[Attacker] Forward unchanged (1) or tamper (2)? Enter 1 or 2: ";
    int choice = 1;
    if (!(cin >> choice)) choice = 1;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    vector<unsigned char> forward_iv = iv, forward_tag = tag, forward_cipher = cipher;

    if (choice == 2) {
        cout << "[Attacker] Tampering options:\n 1) Flip a few bytes in ciphertext (will break auth)\n 2) Replace ciphertext with attacker-chosen plaintext (cannot produce correct tag)\nChoose 1 or 2: ";
        int t = 1; if (!(cin >> t)) t = 1;
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
        if (t == 1) {
            if (!forward_cipher.empty()) forward_cipher[0] ^= 0xFF;
            cout << "[Attacker] Flipped first ciphertext byte.\n";
        } else {
            cout << "[Attacker] Enter a line to replace plaintext with (attacker cannot compute proper tag):\n> ";
            string newmsg; getline(cin, newmsg);
            // attacker cannot compute correct tag without the key; but we still create a "ciphertext" by putting plaintext bytes raw
            forward_iv.assign(12, 0); // some IV placeholder
            forward_tag.assign(16, 0); // placeholder tag (will fail)
            forward_cipher.assign(newmsg.begin(), newmsg.end());
            cout << "[Attacker] Replaced ciphertext with attacker's plaintext (no valid tag).\n";
        }
    } else {
        cout << "[Attacker] Forwarding unchanged ciphertext.\n";
    }

    // Forward everything to server
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); close(c); close(ls); return; }
    sockaddr_in srv{}; srv.sin_family = AF_INET; srv.sin_port = htons(SERVER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &srv.sin_addr);
    if (connect(sock, (sockaddr*)&srv, sizeof(srv)) != 0) {
        cerr << "[Attacker] cannot connect to server (is it running?)\n";
        close(sock); close(c); close(ls); return;
    }

    uint16_t net_fnlen_send = to_net16((uint16_t)fname.size());
    uint16_t net_ivlen_send = to_net16((uint16_t)forward_iv.size());
    uint16_t net_taglen_send = to_net16((uint16_t)forward_tag.size());
    uint64_t net_ctlen_send = htonll((uint64_t)forward_cipher.size());

    if ( write_n(sock, &net_fnlen_send, sizeof(net_fnlen_send)) != sizeof(net_fnlen_send) ||
         write_n(sock, fname.data(), fname.size()) != (ssize_t)fname.size() ||
         write_n(sock, &net_ivlen_send, sizeof(net_ivlen_send)) != sizeof(net_ivlen_send) ||
         write_n(sock, forward_iv.data(), forward_iv.size()) != (ssize_t)forward_iv.size() ||
         write_n(sock, &net_taglen_send, sizeof(net_taglen_send)) != sizeof(net_taglen_send) ||
         write_n(sock, forward_tag.data(), forward_tag.size()) != (ssize_t)forward_tag.size() ||
         write_n(sock, &net_ctlen_send, sizeof(net_ctlen_send)) != sizeof(net_ctlen_send) )
    {
        cerr << "[Attacker] forward header failed\n";
        close(sock); close(c); close(ls); return;
    }

    // send cipher
    size_t sent = 0;
    while (sent < forward_cipher.size()) {
        size_t chunk = min<size_t>(4096, forward_cipher.size() - sent);
        if (write_n(sock, forward_cipher.data() + sent, chunk) != (ssize_t)chunk) {
            cerr << "[Attacker] forward cipher failed\n"; break;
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
    cout << "Enter secret passphrase (will be used to derive AES-256 key): ";
    string pass; getline(cin, pass);
    vector<unsigned char> key;
    if (!derive_key_from_passphrase(pass, key)) { cerr<<"[Client] key derivation failed\n"; return; }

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
    vector<unsigned char> plain(sz);
    in.read((char*)plain.data(), sz);
    in.close();

    // encrypt
    vector<unsigned char> iv, tag, cipher;
    if (!aes_gcm_encrypt(key, plain, iv, tag, cipher)) { cerr<<"[Client] encryption failed\n"; return; }

    // send to attacker (proxy)
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return; }
    sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(ATTACKER_PORT);
    inet_pton(AF_INET, HOST.c_str(), &addr.sin_addr);
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) != 0) { cerr << "[Client] cannot connect to attacker\n"; close(sock); return; }

    uint16_t net_fnlen = to_net16((uint16_t)fname.size());
    uint16_t net_ivlen = to_net16((uint16_t)iv.size());
    uint16_t net_taglen = to_net16((uint16_t)tag.size());
    uint64_t net_ctlen = htonll((uint64_t)cipher.size());

    write_n(sock, &net_fnlen, sizeof(net_fnlen));
    write_n(sock, fname.data(), fname.size());
    write_n(sock, &net_ivlen, sizeof(net_ivlen));
    write_n(sock, iv.data(), iv.size());
    write_n(sock, &net_taglen, sizeof(net_taglen));
    write_n(sock, tag.data(), tag.size());
    write_n(sock, &net_ctlen, sizeof(net_ctlen));
    if (cipher.size() > 0) write_n(sock, cipher.data(), cipher.size());

    cout << "[Client] Encrypted & sent file to attacker. (ciphertext " << cipher.size() << " bytes)\n";
    close(sock);
}

// ---------- main ----------
int main() {
    cout << "MITM AES-GCM demo. Choose role: 1=server 2=attacker 3=client\nEnter 1/2/3: ";
    int c = 0; if (!(cin >> c)) return 0;
    cin.ignore(numeric_limits<streamsize>::max(), '\n');

    OpenSSL_add_all_algorithms(); // init OpenSSL digests/ciphers

    if (c == 1) run_server();
    else if (c == 2) run_attacker();
    else if (c == 3) run_client();
    else cout << "Invalid choice\n";

    EVP_cleanup();
    return 0;
}
