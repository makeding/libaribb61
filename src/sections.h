#ifndef ACAS_SECTIONS_H
#define ACAS_SECTIONS_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

struct acas_ecm_metadata {
    uint8_t associated_information_length = 0;
    uint8_t protocol_number = 0;
    uint8_t broadcaster_id = 0;
    uint8_t work_key_id = 0;
};

struct acas_individual_message {
    std::array<uint8_t, 6> module_id{};
    uint8_t protocol_number = 0;
    uint8_t broadcaster_id = 0;
    uint8_t message_id = 0;
    uint8_t message_control = 0;
    std::vector<uint8_t> message_code;
};

struct acas_common_message {
    uint16_t fixed_message_id = 0;
    uint8_t broadcaster_id = 0;
    uint8_t version = 0;
    uint8_t format_version = 0;
    std::vector<uint8_t> message_code;
};

bool acas_parse_ecm_section(const uint8_t *data,
                            size_t size,
                            std::vector<uint8_t>& ecm,
                            acas_ecm_metadata& metadata);

bool acas_select_emm_payloads(const uint8_t *data,
                              size_t size,
                              const std::array<uint8_t, 6>& cas_module_id,
                              std::vector<std::vector<uint8_t>>& emms);

bool acas_parse_individual_messages(const uint8_t *data, size_t size,
                                    const std::array<uint8_t, 6>& module_id,
                                    std::vector<acas_individual_message>& messages);
bool acas_parse_common_message(const uint8_t *data, size_t size,
                               acas_common_message& message);

#endif
