#ifndef ACAS_CARD_H
#define ACAS_CARD_H

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct acas_card_identity {
    uint16_t ca_system_id = 0;
    std::array<uint8_t, 6> module_id{};
    uint8_t message_partition_length = 0;
};

struct acas_ecm_result {
    std::array<uint8_t, 16> odd_key{};
    std::array<uint8_t, 16> even_key{};
    bool response_valid = false;
    std::string error;
    uint16_t return_code = 0;
    uint8_t broadcaster_id = 0;
};

class AcasCardClient {
public:
    virtual ~AcasCardClient() = default;
    virtual std::string last_error() const { return {}; }
    virtual void set_proxy(const std::string& address) = 0;
    virtual bool get_identity(acas_card_identity& identity) = 0;
    virtual bool process_ecm(const std::vector<uint8_t>& ecm, acas_ecm_result& result) = 0;
    virtual bool process_emm(const std::vector<uint8_t>& emm, uint16_t& return_code) = 0;
    virtual bool process_individual_message(const std::vector<uint8_t>& header,
                                            const std::vector<uint8_t>& code,
                                            std::vector<uint8_t>& decoded) = 0;
};

std::unique_ptr<AcasCardClient> make_acas_card_client();

#endif
