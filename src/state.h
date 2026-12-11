#ifndef ACAS_STATE_H
#define ACAS_STATE_H

#include <array>
#include <chrono>
#include <functional>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "card.h"
#include "routing.h"
#include "sections.h"
#include "aribb61/arib_std_b61.h"
#include <openssl/evp.h>

class AcasState {
public:
    using Clock = std::chrono::steady_clock;
    using Now = std::function<Clock::time_point()>;
    explicit AcasState(std::unique_ptr<AcasCardClient> card = make_acas_card_client(),
                       Now now = [] { return Clock::now(); });

    void set_verbose(bool enabled) { verbose = enabled; }
    void set_proxy(const std::string& address);
    bool get_ca_system_id(uint16_t& id);
    std::optional<uint16_t> ca_system_id() const {
        return identity ? std::optional<uint16_t>(identity->ca_system_id) : std::nullopt;
    }
    void retain_ecm_streams(const std::set<uint32_t>& streams);
    void invalidate_ecm_stream(uint32_t stream) { keys.erase(stream); }
    bool on_ecm(uint32_t stream_id, const std::vector<uint8_t>& ecm, const acas_ecm_metadata& metadata);
    void on_emm_section(const uint8_t *data, size_t size);
    void set_mail_callback(ARIB_STD_B61_MAIL_CALLBACK callback, void *opaque) {
        mail_callback = callback; mail_opaque = opaque;
    }
    bool has_mail_callback() const { return mail_callback != nullptr; }
    void on_message_section(uint32_t stream, const uint8_t *data, size_t size);
    bool decrypt_payload(uint32_t ecm_stream_id, ScramblingAlgorithm algorithm,
                         uint8_t scramble_flag,
                         uint16_t packet_id,
                         uint32_t packet_sequence_number,
                         uint8_t *payload,
                         size_t payload_size,
                         size_t decrypt_size,
                         const std::array<uint8_t, 16> *initial_counter,
                         class AesBatch *batch = nullptr, uint8_t *control = nullptr);

private:
    static void log_ecm(const char *state,
                        const acas_ecm_metadata& metadata,
                        uint16_t return_code,
                        uint8_t broadcaster_id);

    std::unique_ptr<AcasCardClient> card;
    Now now;
    std::optional<acas_card_identity> identity;
    std::set<std::vector<uint8_t>> processed_emms;
    struct KeyState {
        std::vector<uint8_t> last_ecm;
        std::vector<uint8_t> failed_ecm;
        Clock::time_point retry_after{};
        std::array<uint8_t, 16> odd_key{}, even_key{};
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> odd_aes{nullptr, EVP_CIPHER_CTX_free};
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> even_aes{nullptr, EVP_CIPHER_CTX_free};
        std::shared_ptr<class KernelAesCtr> odd_cipher, even_cipher;
        bool has_key = false;
        std::string last_failure;
    };
    std::map<uint32_t, KeyState> keys;
    bool verbose = false;
    bool emm_identity_failed = false;
    ARIB_STD_B61_MAIL_CALLBACK mail_callback = nullptr;
    void *mail_opaque = nullptr;
};

#endif
