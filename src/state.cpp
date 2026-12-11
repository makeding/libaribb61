#include "state.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <utility>
#include <sstream>

#include "crypto/camellia.h"
#ifdef ARIBB61_AFALG_AES
#include "crypto/kernel_aes_ctr.h"
#endif

namespace {

constexpr uint8_t kScrambleEven = 0x02;
constexpr uint8_t kScrambleOdd = 0x03;

void put_be16(uint8_t *p, uint16_t value)
{
    p[0] = static_cast<uint8_t>(value >> 8);
    p[1] = static_cast<uint8_t>(value);
}

void put_be32(uint8_t *p, uint32_t value)
{
    p[0] = static_cast<uint8_t>(value >> 24);
    p[1] = static_cast<uint8_t>(value >> 16);
    p[2] = static_cast<uint8_t>(value >> 8);
    p[3] = static_cast<uint8_t>(value);
}

} // namespace

AcasState::AcasState(std::unique_ptr<AcasCardClient> card, Now now)
    : card(std::move(card)), now(std::move(now))
{
}

void AcasState::set_proxy(const std::string& address)
{
    card->set_proxy(address);
}

bool AcasState::get_ca_system_id(uint16_t& id)
{
    acas_card_identity current;
    if (!card->get_identity(current)) return false;
    if (identity && (identity->module_id != current.module_id ||
                     identity->ca_system_id != current.ca_system_id)) {
        keys.clear();
        processed_emms.clear();
    }
    identity = current;
    id = current.ca_system_id;
    return true;
}

void AcasState::retain_ecm_streams(const std::set<uint32_t>& streams)
{
    std::erase_if(keys, [&](const auto& item) { return !streams.contains(item.first); });
}

bool AcasState::on_ecm(uint32_t stream_id, const std::vector<uint8_t>& ecm,
                       const acas_ecm_metadata& metadata)
{
    if (!keys.contains(stream_id) && keys.size() >= 256) return false;
    auto& state = keys[stream_id];
    auto& last_ecm = state.last_ecm;
    auto& has_key = state.has_key;
    auto& last_failure = state.last_failure;
    if (ecm == last_ecm && has_key) {
        return true;
    }

    const auto started = now();
    if (ecm == state.failed_ecm && started < state.retry_after) return false;
    state.failed_ecm.clear();

    /*
     * A new ECM supersedes the old key generation. Do not let a failed card
     * transaction fall through to decryption with the previous keys; leave
     * packets scrambled and retry when the repeated ECM arrives.
     */
    has_key = false;
    acas_ecm_result result;
    if (!card->process_ecm(ecm, result)) {
        const std::string reason = !result.error.empty() ? result.error : card->last_error();
        const std::string failure = result.response_valid
            ? "card:" + std::to_string(result.return_code) + ":" + std::to_string(result.broadcaster_id)
            : "reader/transport: " + (reason.empty() ? "card communication or response validation failed" : reason);
        if (verbose || failure != last_failure) {
            if (result.response_valid) log_ecm("rejected", metadata, result.return_code, result.broadcaster_id);
            else std::cerr << "ACAS ECM unavailable: " << failure << std::endl;
        }
        const auto finished = now();
        if (!result.response_valid && finished - started >= std::chrono::milliseconds(100)) {
            state.failed_ecm = ecm;
            state.retry_after = finished + std::chrono::milliseconds(250);
        }
        last_failure = failure;
        return false;
    }

    state.odd_key = result.odd_key;
    state.even_key = result.even_key;
    state.odd_aes.reset(EVP_CIPHER_CTX_new());
    state.even_aes.reset(EVP_CIPHER_CTX_new());
    if (!state.odd_aes || !state.even_aes ||
        EVP_EncryptInit_ex(state.odd_aes.get(), EVP_aes_128_ctr(), nullptr, state.odd_key.data(), nullptr) != 1 ||
        EVP_EncryptInit_ex(state.even_aes.get(), EVP_aes_128_ctr(), nullptr, state.even_key.data(), nullptr) != 1)
        return false;
    state.odd_cipher.reset();
    state.even_cipher.reset();
    last_ecm = ecm;
    has_key = true;
    if (!last_failure.empty()) std::cerr << "ACAS ECM processing recovered" << std::endl;
    last_failure.clear();
    if (verbose) log_ecm("updated", metadata, result.return_code, result.broadcaster_id);
    return true;
}

void AcasState::on_emm_section(const uint8_t *data, size_t size)
{
    acas_card_identity identity;
    if (!card->get_identity(identity)) {
        if (verbose || !emm_identity_failed)
            std::cerr << "ACAS EMM ignored: cannot read CAS module identity" << std::endl;
        emm_identity_failed = true;
        return;
    }

    emm_identity_failed = false;
    if (this->identity && (this->identity->module_id != identity.module_id ||
                           this->identity->ca_system_id != identity.ca_system_id)) {
        keys.clear();
        processed_emms.clear();
    }
    this->identity = identity;
    std::vector<std::vector<uint8_t>> emms;
    if (!acas_select_emm_payloads(data, size, identity.module_id, emms)) {
        return;
    }

    bool updated = false;
    for (const auto& emm : emms) {
        if (processed_emms.contains(emm)) continue;

        uint16_t return_code = 0;
        if (!card->process_emm(emm, return_code)) {
            std::cerr << "ACAS EMM rejected: return=0x" << std::hex
                      << std::setw(4) << std::setfill('0') << return_code
                      << std::setfill(' ') << std::dec << std::endl;
            continue;
        }

        if (processed_emms.size() >= 256) processed_emms.clear();
        processed_emms.insert(emm);
        updated = true;
    }

    if (!updated) return;
    for (auto& [id, state] : keys) {
        state.last_ecm.clear();
        state.failed_ecm.clear();
    }
    if (verbose) std::cerr << "ACAS EMM updated work-key state: ca_system_id=0x"
              << std::hex << std::setw(4) << std::setfill('0')
              << identity.ca_system_id << std::setfill(' ') << std::dec
              << std::endl;
}

void AcasState::on_message_section(uint32_t stream, const uint8_t *data, size_t size)
{
    acas_card_identity current;
    if (!card->get_identity(current)) return;
    ARIB_STD_B61_MAIL_MESSAGE event{};
    event.stream_id = stream;
    event.ca_system_id = current.ca_system_id;
    std::copy(current.module_id.begin(), current.module_id.end(), event.card_id);
    acas_common_message common;
    if (acas_parse_common_message(data, size, common)) {
        event.common = 1;
        event.broadcaster_id = common.broadcaster_id;
        event.fixed_message_id = common.fixed_message_id;
        event.version = common.version;
        event.format_version = common.format_version;
        event.data = common.message_code.data();
        event.size = static_cast<uint32_t>(common.message_code.size());
        mail_callback(mail_opaque, &event);
        return;
    }
    std::vector<acas_individual_message> messages;
    if (!acas_parse_individual_messages(data, size, current.module_id, messages)) return;
    for (const auto& message : messages) {
        if (message.message_control != 2) continue;
        std::vector<uint8_t> decoded;
        if (message.protocol_number == 0xff) decoded = message.message_code;
        else {
            std::vector<uint8_t> header(current.module_id.begin(), current.module_id.end());
            header.push_back(message.protocol_number);
            header.push_back(message.broadcaster_id);
            header.push_back(message.message_control);
            if (!card->process_individual_message(header, message.message_code, decoded)) {
                event.broadcaster_id = message.broadcaster_id;
                event.message_id = message.message_id;
                event.error = 1;
                mail_callback(mail_opaque, &event);
                event.error = 0;
                continue;
            }
        }
        event.broadcaster_id = message.broadcaster_id;
        event.message_id = message.message_id;
        event.data = decoded.data();
        event.size = static_cast<uint32_t>(decoded.size());
        mail_callback(mail_opaque, &event);
    }
}

bool AcasState::decrypt_payload(uint32_t ecm_stream_id, ScramblingAlgorithm algorithm,
                                uint8_t scramble_flag,
                                uint16_t packet_id,
                                uint32_t packet_sequence_number,
                                uint8_t *payload,
                                size_t payload_size,
                                size_t decrypt_size,
                                const std::array<uint8_t, 16> *initial_counter,
                                AesBatch *batch, uint8_t *control)
{
    const auto it = keys.find(ecm_stream_id);
    if (payload_size < decrypt_size || decrypt_size <= 8 ||
        it == keys.end() || !it->second.has_key) {
        return false;
    }

    const std::array<uint8_t, 16> *key = nullptr;
    if (scramble_flag == kScrambleEven) {
        key = &it->second.even_key;
    } else if (scramble_flag == kScrambleOdd) {
        key = &it->second.odd_key;
    }
    if (!key) {
        return false;
    }

    std::array<uint8_t, 16> iv{};
    if (initial_counter) {
        iv = *initial_counter;
    } else {
        put_be16(iv.data(), packet_id);
        put_be32(iv.data() + 2, packet_sequence_number);
    }

    switch (algorithm) {
    case ScramblingAlgorithm::Aes128Ctr: {
#ifdef ARIBB61_AFALG_AES
        auto &cipher = scramble_flag == kScrambleEven ? it->second.even_cipher : it->second.odd_cipher;
        if (!cipher) cipher = std::make_shared<KernelAesCtr>(*key);
        if (batch) {
            batch->add(cipher, iv, payload + 8, decrypt_size - 8, control);
            return true;
        }
        ARIB_STD_B61_STATISTICS counters{};
        AesBatch single(counters);
        single.add(cipher, iv, payload + 8, decrypt_size - 8, control);
        return single.flush();
#else
        auto* ctx = (scramble_flag == kScrambleEven ? it->second.even_aes : it->second.odd_aes).get();
        int written = 0;
        const auto size = static_cast<int>(decrypt_size - 8);
        return EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, iv.data()) == 1 &&
               EVP_EncryptUpdate(ctx, payload + 8, &written, payload + 8, size) == 1 && written == size;
#endif
    }
    case ScramblingAlgorithm::Camellia128Ctr:
        return camellia128_ctr_xcrypt(key->data(), iv.data(), payload + 8, decrypt_size - 8);
    }
    return false;
}

void AcasState::log_ecm(const char *state,
                        const acas_ecm_metadata& metadata,
                        uint16_t return_code,
                        uint8_t broadcaster_id)
{
    std::cerr << "ACAS ECM " << state
              << ": associated_information_length=" << std::dec
              << static_cast<unsigned>(metadata.associated_information_length)
              << " protocol=0x" << std::hex << std::setw(2)
              << std::setfill('0') << static_cast<unsigned>(metadata.protocol_number)
              << " broadcaster=0x" << std::setw(2)
              << static_cast<unsigned>(metadata.broadcaster_id)
              << " work_key_id=0x" << std::setw(2)
              << static_cast<unsigned>(metadata.work_key_id);
    std::cerr << " return=0x" << std::hex << std::setw(4) << return_code
              << " card_broadcaster=0x" << std::setw(2)
              << static_cast<unsigned>(broadcaster_id)
              << std::setfill(' ') << std::dec << std::endl;
}
