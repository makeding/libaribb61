#pragma once
#include <array>
#include <cstring>
#include <vector>
#include <memory>
#include "aribb61/arib_std_b61.h"
#include <linux/if_alg.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

class KernelAesCtr {
    int op = -1;
public:
    explicit KernelAesCtr(const std::array<uint8_t, 16>& key) {
        sockaddr_alg addr{};
        addr.salg_family = AF_ALG;
        std::memcpy(addr.salg_type, "skcipher", sizeof("skcipher"));
        std::memcpy(addr.salg_name, "ecb(aes)", sizeof("ecb(aes)"));
        int tfm = socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (tfm < 0) return;
        if (bind(tfm, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
            setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key.data(), key.size()) == 0)
            op = accept4(tfm, nullptr, nullptr, SOCK_CLOEXEC);
        close(tfm);
    }
    ~KernelAesCtr() { if (op >= 0) close(op); }
    KernelAesCtr(const KernelAesCtr&) = delete;
    KernelAesCtr& operator=(const KernelAesCtr&) = delete;
    bool encrypt_blocks(std::vector<uint8_t>& blocks) {
        if (op < 0) return false;
        size_t n = blocks.size();
        alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(uint32_t))]{};
        iovec io{blocks.data(), n};
        msghdr msg{};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_ALG;
        c->cmsg_type = ALG_SET_OP;
        c->cmsg_len = CMSG_LEN(sizeof(uint32_t));
        uint32_t operation = ALG_OP_ENCRYPT;
        std::memcpy(CMSG_DATA(c), &operation, sizeof(operation));
        return sendmsg(op, &msg, 0) == static_cast<ssize_t>(n) &&
               recv(op, blocks.data(), n, 0) == static_cast<ssize_t>(n);
    }
};

class AesBatch {
    struct Packet { uint8_t* data; uint8_t* control; size_t length, offset; };
    std::vector<Packet> packets;
    std::vector<uint8_t> blocks;
    std::shared_ptr<KernelAesCtr> cipher;
public:
    ARIB_STD_B61_STATISTICS& stats;
    explicit AesBatch(ARIB_STD_B61_STATISTICS& s) : stats(s) {}
    void add(const std::shared_ptr<KernelAesCtr>& next, std::array<uint8_t,16> counter,
             uint8_t* data, size_t n, uint8_t* control) {
        if (cipher != next || blocks.size() + ((n + 15) & ~size_t(15)) > 65536) flush();
        cipher = next;
        const size_t offset = blocks.size();
        packets.push_back({data, control, n, offset});
        blocks.resize(offset + ((n + 15) & ~size_t(15)));
        uint32_t low;
        std::memcpy(&low, counter.data() + 12, 4);
        low = ntohl(low);
        for (size_t i = 0; i < n; i += 16) {
            auto* dst = blocks.data() + offset + i;
            const uint32_t word = htonl(low);
            std::memcpy(dst, counter.data(), 12);
            std::memcpy(dst + 12, &word, 4);
            if (++low == 0)
                for (int j = 11; j >= 0 && ++counter[j] == 0; --j) {}
        }
    }
    bool flush() {
        if (packets.empty()) return true;
        bool ok = cipher->encrypt_blocks(blocks);
        for (const auto& p : packets) {
            if (ok) {
                for (size_t i = 0; i < p.length; ++i) p.data[i] ^= blocks[p.offset+i];
                if (p.control) *p.control &= static_cast<uint8_t>(~0x18);
                ++stats.decrypted_packet_count;
            } else ++stats.undecrypted_packet_count;
        }
        packets.clear(); blocks.clear(); cipher.reset();
        return ok;
    }
};
