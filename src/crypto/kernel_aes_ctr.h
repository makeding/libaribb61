#pragma once
#include <algorithm>
#include <array>
#include <cstring>
#include <cstdlib>
#include <new>
#include <vector>
#include <memory>
#include "aribb61/arib_std_b61.h"
#include <linux/if_alg.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
#include <arm_neon.h>
#endif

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
    bool encrypt_blocks(uint8_t* blocks, size_t n) {
        if (op < 0) return false;
        alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(uint32_t))]{};
        iovec io{blocks, n};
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
               recv(op, blocks, n, 0) == static_cast<ssize_t>(n);
    }
};

class AesBatch {
    struct Packet { uint8_t* data; uint8_t* control; size_t length, offset; };
    struct Group {
        std::shared_ptr<KernelAesCtr> cipher;
        std::vector<Packet> packets;
        std::unique_ptr<uint8_t, decltype(&std::free)> blocks{nullptr, &std::free};
        size_t block_size = 0;
    };
    std::vector<Group> groups;
    bool flush_group(Group& group) {
        if (group.packets.empty()) return true;
        const size_t padded = (group.block_size + 63) & ~size_t(63);
        std::memset(group.blocks.get() + group.block_size, 0, padded - group.block_size);
        bool ok = group.cipher->encrypt_blocks(group.blocks.get(), padded);
        for (const auto& p : group.packets) {
            if (ok) {
                size_t i = 0;
#if defined(__ARM_NEON) || defined(__ARM_NEON__)
                for (; i + 64 <= p.length; i += 64) {
                    const uint8_t* stream = group.blocks.get() + p.offset + i;
                    for (size_t j = 0; j < 64; j += 16)
                        vst1q_u8(p.data + i + j,
                                 veorq_u8(vld1q_u8(p.data + i + j), vld1q_u8(stream + j)));
                }
                for (; i + 16 <= p.length; i += 16) {
                    uint8x16_t input = vld1q_u8(p.data + i);
                    uint8x16_t stream = vld1q_u8(group.blocks.get() + p.offset + i);
                    vst1q_u8(p.data + i, veorq_u8(input, stream));
                }
#endif
                for (; i < p.length; ++i) p.data[i] ^= group.blocks.get()[p.offset+i];
                if (p.control) *p.control &= static_cast<uint8_t>(~0x18);
                ++stats.decrypted_packet_count;
            } else ++stats.undecrypted_packet_count;
        }
        group.packets.clear();
        group.block_size = 0;
        return ok;
    }
public:
    ARIB_STD_B61_STATISTICS& stats;
    explicit AesBatch(ARIB_STD_B61_STATISTICS& s) : stats(s) {}
    void add(const std::shared_ptr<KernelAesCtr>& next, std::array<uint8_t,16> counter,
             uint8_t* data, size_t n, uint8_t* control) {
        auto it = std::find_if(groups.begin(), groups.end(), [&](const Group& group) { return group.cipher == next; });
        if (it == groups.end()) {
            it = std::find_if(groups.begin(), groups.end(), [](const Group& group) { return !group.cipher; });
            if (it == groups.end()) {
                groups.emplace_back();
                it = groups.end() - 1;
                void* storage = nullptr;
                if (posix_memalign(&storage, 4096, 65536) != 0) throw std::bad_alloc();
                it->blocks.reset(static_cast<uint8_t*>(storage));
                it->cipher = next;
            } else {
                it->cipher = next;
            }
        }
        Group& group = *it;
        if (group.block_size + ((n + 15) & ~size_t(15)) > 65536) flush_group(group);
        const size_t offset = group.block_size;
        group.packets.push_back({data, control, n, offset});
        group.block_size += (n + 15) & ~size_t(15);
        uint32_t low;
        std::memcpy(&low, counter.data() + 12, 4);
        low = ntohl(low);
        for (size_t i = 0; i < n; i += 16) {
            auto* dst = group.blocks.get() + offset + i;
            const uint32_t word = htonl(low);
            std::memcpy(dst, counter.data(), 12);
            std::memcpy(dst + 12, &word, 4);
            if (++low == 0)
                for (int j = 11; j >= 0 && ++counter[j] == 0; --j) {}
        }
    }
    bool flush() {
        bool ok = true;
        for (auto& group : groups) {
            ok = flush_group(group) && ok;
            group.cipher.reset();
        }
        return ok;
    }
};
